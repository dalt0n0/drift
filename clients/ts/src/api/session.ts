import axios from 'axios'

const KEY = 'drift.token'

export const getToken = () => localStorage.getItem(KEY)
export const setToken = (token: string) => localStorage.setItem(KEY, token)
export const clearToken = () => localStorage.removeItem(KEY)

/** Get a new access token with the refresh cookie. Returns null if the session is over.
 *
 *  Each refresh token works once, so tabs must take turns. A tab that had to wait uses the
 *  token that another one just got. */
export async function refresh(expired: string | null): Promise<string | null> {
  const renew = async () => {
    const current = getToken()
    if (current && current !== expired) return current
    try {
      const { data } = await axios.post<{ access_token: string }>('/api/auth/refresh')
      setToken(data.access_token)
      return data.access_token
    } catch (err) {
      // Only a refusal ends the session, not a server that is restarting
      if (axios.isAxiosError(err) && err.response?.status === 401) return null
      throw err
    }
  }
  // Browsers offer locks on HTTPS and localhost only
  return navigator.locks ? navigator.locks.request('drift.refresh', renew) : (pending ??= renew().finally(() => (pending = null)))
}
let pending: Promise<string | null> | null = null
