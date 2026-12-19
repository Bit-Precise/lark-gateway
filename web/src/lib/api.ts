export type Page<T> = {
  data: T[]
  total: number
  page: number
  page_size: number
}
export type Profile = {
  user_id: string
  nickname?: string
  picture?: string
  email?: string
}
export type User = Profile & { is_global_admin: boolean }
export type Member = Profile & { role: "maintainer" | "developer" }
export type App = {
  app_id: string
  app_name?: string
  avatar_url?: string
  status: string
  upstream_state: string
}
export type Consumer = {
  app_id: string
  consumer_id: string
  consumer_name: string
  status: string
  credential_version: number
  allow_websocket_response: boolean
  event_types: string[]
  scopes: string[]
  chat_ids?: string[]
}
export type Socket = {
  app_id: string
  consumer_id: string
  state: string
  last_disconnected_at?: string
  connection?: {
    connection_id: string
    connected_at: string
    last_ping_at?: string
    client_ip: string
    user_agent: string | null
  }
}
export type Audit = Record<string, string | number | null>

export type API = <T>(
  path: string,
  method?: string,
  body?: unknown,
  signal?: AbortSignal
) => Promise<T>

export function createAPI(token: string): API {
  return async (path, method = "GET", body, signal) => {
    const response = await fetch("/lark-gateway/v1" + path, {
      method,
      signal,
      cache: "no-store",
      headers: {
        Authorization: "Bearer " + token,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    if (!response.ok) {
      const result = await response.json().catch(() => null)
      throw new Error(
        result?.error?.message ?? "请求失败 (" + response.status + ")"
      )
    }
    return response.status === 204 ? undefined : response.json()
  }
}

export function pageURL(
  path: string,
  page: number,
  filters: Record<string, string> = {}
) {
  const params = new URLSearchParams({ page: String(page), page_size: "20" })
  for (const [key, val] of Object.entries(filters))
    if (val.trim()) params.set(key, val.trim())
  return path + "?" + params.toString()
}

export function list(value: FormDataEntryValue | null) {
  return [
    ...new Set(
      String(value ?? "")
        .split(/[\s,]+/)
        .filter(Boolean)
    ),
  ]
}
