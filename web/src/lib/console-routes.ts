import { matchPath } from "react-router-dom"

export type ConsoleTab =
  "apps" | "consumers" | "websockets" | "events" | "requests" | "users"

export type ConsoleRoute = {
  admin: boolean
  tab: ConsoleTab
  appId?: string
  consumerId?: string
  auditDetail?: boolean
  createConsumer?: boolean
}

export function consolePath({
  admin,
  tab,
  appId,
  consumerId,
  auditDetail,
  createConsumer,
}: ConsoleRoute) {
  const base = admin ? "/admin" : ""
  const detail = auditDetail ? "/detail" : ""
  if (admin && auditDetail) return base + "/" + tab + detail
  if (!appId || tab === "users" || tab === "websockets") return base + "/" + tab
  const app = base + "/apps/" + encodeURIComponent(appId)
  if (tab === "apps") return app
  const consumers = app + "/consumers"
  const consumer = consumerId
    ? consumers + "/" + encodeURIComponent(consumerId)
    : undefined
  if (tab === "consumers") {
    return admin && createConsumer
      ? consumers + "/new"
      : (consumer ?? consumers)
  }
  return (consumer ?? app) + "/" + tab + detail
}

export function matchConsoleRoute(pathname: string): ConsoleRoute | undefined {
  const admin = pathname === "/admin" || pathname.startsWith("/admin/")
  const path = admin ? pathname.slice("/admin".length) : pathname
  const match = (pattern: string) =>
    matchPath({ path: pattern, caseSensitive: true }, path)?.params
  for (const tab of ["apps", "consumers", "events", "requests"] as const) {
    if (match("/" + tab)) return { admin, tab }
  }
  if (admin) {
    for (const tab of ["websockets", "users"] as const) {
      if (match("/" + tab)) return { admin, tab }
    }
    const appId = match("/apps/:appId/consumers/new")?.appId
    if (appId && appIDPattern.test(appId))
      return { admin, tab: "consumers", appId, createConsumer: true }
    for (const tab of ["events", "requests"] as const) {
      if (match("/" + tab + "/detail")) return { admin, tab, auditDetail: true }
    }
  }
  const consumerPath = "/apps/:appId/consumers/:consumerId"
  for (const tab of ["consumers", "events", "requests"] as const) {
    if (!admin && tab !== "consumers") {
      const detail = match(consumerPath + "/" + tab + "/detail")
      if (
        detail?.appId &&
        appIDPattern.test(detail.appId) &&
        detail.consumerId &&
        uuidPattern.test(detail.consumerId)
      ) {
        return {
          admin,
          tab,
          appId: detail.appId,
          consumerId: detail.consumerId,
          auditDetail: true,
        }
      }
    }
    const consumer = match(
      tab === "consumers" ? consumerPath : consumerPath + "/" + tab
    )
    if (
      consumer?.appId &&
      appIDPattern.test(consumer.appId) &&
      consumer.consumerId &&
      uuidPattern.test(consumer.consumerId)
    ) {
      return {
        admin,
        tab,
        appId: consumer.appId,
        consumerId: consumer.consumerId,
      }
    }
    const app = match("/apps/:appId/" + tab)
    if (app?.appId && appIDPattern.test(app.appId))
      return { admin, tab, appId: app.appId }
  }
  // Existing bookmarks for the application page open its consumers.
  const appId = match("/apps/:appId")?.appId
  if (appId && appIDPattern.test(appId))
    return { admin, tab: "consumers", appId }
}

const appIDPattern = /^cli_[0-9a-f]{16}$/
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
