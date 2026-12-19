import { matchPath } from "react-router-dom"

export type ConsoleTab = "apps" | "websockets" | "events" | "requests" | "users"
export type AppSection = "consumers" | "events" | "requests"

export type ConsoleRoute = {
  admin: boolean
  tab: ConsoleTab
  appId?: string
  consumerId?: string
  createConsumer?: boolean
  section?: AppSection
}

export function consolePath({
  admin,
  tab,
  appId,
  consumerId,
  createConsumer,
  section,
}: ConsoleRoute) {
  const base = (admin ? "/admin" : "") + "/" + tab
  if (!appId) return base
  const app = base + "/" + encodeURIComponent(appId)
  if (createConsumer && admin) return app + "/consumers/new"
  if (consumerId) return app + "/consumers/" + encodeURIComponent(consumerId)
  return section && section !== "consumers" ? app + "/" + section : app
}

export function matchConsoleRoute(pathname: string): ConsoleRoute | undefined {
  const admin = pathname === "/admin" || pathname.startsWith("/admin/")
  const path = admin ? pathname.slice("/admin".length) : pathname
  if (matchPath({ path: "/apps", caseSensitive: true }, path))
    return { admin, tab: "apps" }
  if (admin) {
    for (const tab of ["websockets", "events", "requests", "users"] as const) {
      if (matchPath({ path: "/" + tab, caseSensitive: true }, path))
        return { admin, tab }
    }
    const appId = matchPath(
      { path: "/apps/:appId/consumers/new", caseSensitive: true },
      path
    )?.params.appId
    if (appId && appIDPattern.test(appId)) {
      return { admin, tab: "apps", appId, createConsumer: true }
    }
  }

  const consumer = matchPath(
    { path: "/apps/:appId/consumers/:consumerId", caseSensitive: true },
    path
  )?.params
  if (
    consumer?.appId &&
    appIDPattern.test(consumer.appId) &&
    consumer.consumerId &&
    consumerIDPattern.test(consumer.consumerId)
  ) {
    return {
      admin,
      tab: "apps",
      appId: consumer.appId,
      consumerId: consumer.consumerId,
    }
  }
  for (const section of ["events", "requests", "consumers"] as const) {
    const segment = section === "consumers" ? "" : "/" + section
    const appId = matchPath(
      { path: "/apps/:appId" + segment, caseSensitive: true },
      path
    )?.params.appId
    if (appId && appIDPattern.test(appId))
      return { admin, tab: "apps", appId, section }
  }
}

const appIDPattern = /^cli_[0-9a-f]{16}$/
const consumerIDPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
