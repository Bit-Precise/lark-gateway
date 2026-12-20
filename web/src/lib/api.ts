import {
  operationsById,
  type components,
  type operations,
} from "./openapi.generated"

type Schemas = components["schemas"]
export type User = Schemas["UserProfile"]
export type Profile = Omit<User, "is_global_admin">
export type Member = Schemas["ConsumerMember"]
export type App = Schemas["App"]
export type Consumer = Schemas["Consumer"]
export type ConsumerOption = Schemas["ConsumerOption"]
export type Socket = Schemas["ConsumerWebSocketStatus"]
export type EventAuditSummary = Schemas["EventAuditSummary"]
export type EventAuditDetails = Schemas["EventAuditDetails"]
export type EventAuditRecord = Schemas["EventAuditRecord"]
export type RequestAudit = Schemas["OpenApiAuditRecord"]
export type ResourceStatus = Schemas["ResourceStatus"]
export type Page<T> = Omit<Success<"listApps">, "data"> & { data: T[] }

type Operation = keyof operations
type Body<K extends Operation> = [
  NonNullable<operations[K]["requestBody"]>,
] extends [never]
  ? never
  : NonNullable<operations[K]["requestBody"]> extends {
        content: { "application/json": infer T }
      }
    ? T
    : never
type Path<K extends Operation> = operations[K]["parameters"]["path"]
type JSONContent<T> = T extends { content: { "application/json": infer R } }
  ? R
  : void
type Success<K extends Operation> = JSONContent<
  operations[K]["responses"][Extract<
    keyof operations[K]["responses"],
    200 | 201 | 204
  >]
>
type Request<K extends Operation> = {
  query?: operations[K]["parameters"]["query"]
  signal?: AbortSignal
} & ([Path<K>] extends [never | undefined]
  ? { path?: never }
  : { path: Path<K> }) &
  ([NonNullable<operations[K]["requestBody"]>] extends [never]
    ? { body?: never }
    : { body: Body<K> })

export type API = <K extends Operation>(
  operation: K,
  options: Request<NoInfer<K>>
) => Promise<Success<K>>

export const sessionExpiredEvent = "lark-gateway:session-expired"

export class APIError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

export function createAPI(mode: "user" | "admin" = "user"): API {
  return async function request<K extends Operation>(
    operation: K,
    options: Request<NoInfer<K>>
  ): Promise<Success<K>> {
    const [method, template] = operationsById[operation]
    const params = options.path as Record<string, string> | undefined
    const path = template.replace(/\{([^}]+)\}/g, (_, key: string) => {
      const value = params?.[key]
      if (value === undefined) throw new Error("缺少请求路径参数")
      return encodeURIComponent(value)
    })
    const query = new URLSearchParams()
    for (const [key, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined) query.set(key, String(value))
    }
    const response = await fetch(
      path + (query.size ? "?" + query.toString() : ""),
      {
        method: method.toUpperCase(),
        signal: options.signal,
        cache: "no-store",
        headers: {
          "X-Lark-Gateway-Mode": mode,
          ...(method === "get" ? {} : { "X-Lark-Gateway-Request": "console" }),
          ...(options.body === undefined
            ? {}
            : { "Content-Type": "application/json" }),
        },
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
      }
    )
    if (!response.ok) {
      if (response.status === 401)
        window.dispatchEvent(new Event(sessionExpiredEvent))
      const result: components["schemas"]["GatewayError"] | null =
        await response.json().catch(() => null)
      throw new APIError(
        result?.error?.message ?? "请求失败 (" + response.status + ")",
        response.status
      )
    }
    return response.status === 204 ? (undefined as Success<K>) : response.json()
  }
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
