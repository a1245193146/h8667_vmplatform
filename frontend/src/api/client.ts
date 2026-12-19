// 同域部署：fetch 带 cookie 即可，无 token 可管。
// 统一解包后端约定的 {ok, data, error} 信封。
export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers || {}),
    },
  })
  let payload: any = null
  try {
    payload = await resp.json()
  } catch {
    /* 非 JSON 响应按无载荷处理，下面统一走错误分支 */
  }
  if (!resp.ok || !payload || payload.ok !== true) {
    throw new ApiError(payload?.error || `请求失败（HTTP ${resp.status}）`, resp.status)
  }
  return payload.data as T
}

export const api = {
  get: <T>(url: string) => request<T>(url, { cache: 'no-store' }),
  post: <T>(url: string, body?: unknown) =>
    request<T>(url, { method: 'POST', body: JSON.stringify(body ?? {}) }),
}
