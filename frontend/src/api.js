const DEV = import.meta.env.DEV
export const API = DEV ? 'http://127.0.0.1:8000' : ''
const KEY = 'cs_token'

export const getToken = () => {
  try { return localStorage.getItem(KEY) } catch { return null }
}
export const setToken = (t) => {
  try { localStorage.setItem(KEY, t) } catch { /* storage unavailable */ }
}
export const clearToken = () => {
  try { localStorage.removeItem(KEY) } catch { /* storage unavailable */ }
}

// fetch that adds the login token; if the server says "not logged in", log out
export async function authFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) }
  const t = getToken()
  if (t) headers.Authorization = 'Bearer ' + t
  const res = await window.fetch(url, { ...options, headers })
  if (res.status === 401) {
    clearToken()
    window.dispatchEvent(new Event('auth-expired'))
  }
  return res
}