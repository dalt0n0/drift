import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { clearToken, getToken, refresh } from './session'

export const api = axios.create({
  baseURL: '/api',
  // severity=high&severity=low, as FastAPI expects
  paramsSerializer: { indexes: null },
})

api.interceptors.request.use(config => {
  const token = getToken()
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// These answer 401 for a wrong password or code, not for an expired session
const OWN_401 = ['/auth/login', '/auth/change-password', '/auth/mfa/disable']

type Config = InternalAxiosRequestConfig & { retried?: boolean }

api.interceptors.response.use(undefined, async (err: AxiosError<{ detail?: { title?: string } }>) => {
  const config = err.config as Config | undefined
  if (config && err.response?.status === 401 && !OWN_401.includes(config.url ?? '')) {
    const used = String(config.headers.Authorization ?? '').replace('Bearer ', '') || null
    if (!config.retried && (await refresh(used))) {
      config.retried = true
      return api(config)
    }
    clearToken()
    if (location.pathname !== '/login') {
      const next = encodeURIComponent(location.pathname + location.search)
      location.assign(`/login?next=${next}`)
    }
  }
  if (err.response?.data?.detail?.title === 'Password Change Required' && location.pathname !== '/change-password') {
    location.assign('/change-password')
  }
  throw err
})
