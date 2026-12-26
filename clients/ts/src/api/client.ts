import axios from 'axios'

export const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' },
})

// Attach JWT from storage on every request
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('drift.token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// On 401, clear token and redirect to login — but not for auth endpoints themselves
api.interceptors.response.use(
  (res) => res,
  (err) => {
    const url: string = err.config?.url ?? ''
    // These return 401 for a wrong password or an expired cookie, not a dead session
    const isAuthEndpoint = ['/auth/login', '/auth/refresh', '/auth/change-password'].some(p => url.includes(p))
    if (err.response?.status === 401 && !isAuthEndpoint) {
      localStorage.removeItem('drift.token')
      localStorage.removeItem('drift.user')
      window.location.href = '/login'
    }
    // The server refuses everything else until a required password change is done
    if (
      err.response?.data?.detail?.title === 'Password Change Required' &&
      window.location.pathname !== '/change-password'
    ) {
      window.location.href = '/change-password'
    }
    return Promise.reject(err)
  },
)
