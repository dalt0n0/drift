import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { beforeEach, expect, it, vi } from 'vitest'
import { api } from '../api/client'
import { errorMessage } from '../api/errors'
import { getToken, setToken } from '../api/session'

const refuse = (config: InternalAxiosRequestConfig, status: number, detail: unknown) =>
  Promise.reject(new AxiosError('refused', undefined, config, null, { status, data: { detail }, config, headers: {}, statusText: '' }))

/** Accepts only the token "new". */
const server = vi.fn((config: InternalAxiosRequestConfig) =>
  config.headers.Authorization === 'Bearer new'
    ? Promise.resolve({ data: 'ok', status: 200, statusText: '', headers: {}, config })
    : refuse(config, 401, { title: 'Unauthorized', detail: 'Expired' }))

beforeEach(() => { server.mockClear(); api.defaults.adapter = server; setToken('old') })

it('renews an expired session once for all waiting requests', async () => {
  const post = vi.spyOn(axios, 'post').mockResolvedValue({ data: { access_token: 'new' } })
  const answers = await Promise.all([api.get('/a'), api.get('/b'), api.get('/c')])
  expect(answers.map(a => a.data)).toEqual(['ok', 'ok', 'ok'])
  expect(post).toHaveBeenCalledTimes(1)
  expect(getToken()).toBe('new')
})

it('keeps the session when the server is only unreachable', async () => {
  vi.spyOn(axios, 'post').mockRejectedValue(new AxiosError('down'))
  await expect(api.get('/a')).rejects.toThrow('down')
  expect(getToken()).toBe('old')
})

it('does not renew after a wrong password', async () => {
  const post = vi.spyOn(axios, 'post')
  const error = await api.post('/auth/login').catch(err => err)
  expect(errorMessage(error)).toBe('Expired')
  expect(post).not.toHaveBeenCalled()
})

it('explains validation errors', async () => {
  api.defaults.adapter = config => refuse(config, 422, [{ msg: 'Value error, Title cannot be empty' }])
  expect(errorMessage(await api.get('/a').catch(err => err))).toBe('Title cannot be empty')
})
