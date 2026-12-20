import { lazy, Suspense, useEffect, useMemo, useState } from "react"
import { UserManager, WebStorageStateStore } from "oidc-client-ts"
import {
  BrowserRouter,
  Navigate,
  useLocation,
  useNavigate,
} from "react-router-dom"
import { Cable, LogIn } from "lucide-react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { SidebarProvider } from "@/components/ui/sidebar"
import { TooltipProvider } from "@/components/ui/tooltip"
import { createAPI, type User } from "@/lib/api"
import { consolePath, matchConsoleRoute } from "@/lib/console-routes"

const Console = lazy(() => import("@/Console"))
const consoleBase = "/lark-gateway"
const adminModeKey = "lark-gateway.adminModeUser"

type Session = { manager: UserManager; token?: string; profile?: User }
async function startSession(): Promise<Session> {
  const config = await createAPI()("getBrowserOIDCConfig", {})
  if (!config.client_id) throw new Error("部署尚未配置 OIDC 浏览器客户端")
  const redirect = location.origin + consoleBase + "/"
  const manager = new UserManager({
    authority: config.authority,
    client_id: config.client_id,
    redirect_uri: redirect,
    post_logout_redirect_uri: redirect,
    response_type: "code",
    scope: "openid profile email",
    ...(config.discovery_url
      ? { metadataUrl: new URL(config.discovery_url, location.origin).href }
      : {}),
    ...(config.audience_parameter === "audience"
      ? { extraQueryParams: { audience: config.audience } }
      : { resource: config.audience }),
    userStore: new WebStorageStateStore({ store: sessionStorage }),
    automaticSilentRenew: false,
  })
  const query = new URLSearchParams(location.search)
  const callback =
    query.has("state") && (query.has("code") || query.has("error"))
  const auth = callback
    ? await manager.signinRedirectCallback()
    : await manager.getUser()
  if (callback) {
    const returnPath =
      typeof auth?.state === "string" &&
      matchConsoleRoute(auth.state.split("?", 1)[0])
        ? auth.state
        : "/"
    history.replaceState(null, "", consoleBase + returnPath)
  }
  if (callback || !auth || auth.expired) sessionStorage.removeItem(adminModeKey)
  if (!auth || auth.expired) return { manager }
  const token = auth.access_token
  const profile = await createAPI(token)("getCurrentUser", {})
  return { manager, token, profile }
}

let sessionRequest: Promise<Session> | undefined

export default function App() {
  const [session, setSession] = useState<Session>()
  const [error, setError] = useState("")
  useEffect(() => {
    let cancelled = false
    sessionRequest ??= startSession()
    sessionRequest
      .then((value) => {
        if (!cancelled) setSession(value)
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message)
      })
    return () => {
      cancelled = true
    }
  }, [])
  useEffect(() => {
    if (!session?.token) return
    const { manager } = session
    return manager.events.addAccessTokenExpired(() => {
      sessionStorage.removeItem(adminModeKey)
      sessionRequest = undefined
      void manager.removeUser().then(() => setSession({ manager }))
    })
  }, [session])
  const profile = session?.profile
  if (session?.token && profile) {
    return (
      <BrowserRouter basename={consoleBase}>
        <ConsoleSession
          key={profile.user_id}
          token={session.token}
          profile={profile}
          onLogout={() => {
            sessionStorage.removeItem(adminModeKey)
            void session.manager.removeUser().then(() => location.reload())
          }}
        />
      </BrowserRouter>
    )
  }

  return (
    <div className="min-h-svh bg-background text-foreground">
      <header className="border-b">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-2 font-semibold">
            <Cable className="size-5" /> lark-gateway
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-md px-4 pt-20">
        <Card>
          <CardHeader>
            <CardTitle>管理控制台</CardTitle>
            <CardDescription>使用组织的 OIDC 账号登录。</CardDescription>
          </CardHeader>
          <CardContent>
            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : session ? (
              <Button
                onClick={() =>
                  void session.manager
                    .signinRedirect({
                      state:
                        location.pathname.slice(consoleBase.length) +
                        location.search,
                    })
                    .catch((err: Error) => setError(err.message))
                }
              >
                <LogIn /> 登录
              </Button>
            ) : (
              <Skeleton className="h-8 w-24" />
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  )
}

function ConsoleSession({
  token,
  profile,
  onLogout,
}: {
  token: string
  profile: User
  onLogout: () => void
}) {
  const [adminMode, setAdminMode] = useState(
    () => sessionStorage.getItem(adminModeKey) === profile.user_id
  )
  const { pathname, search } = useLocation()
  const navigate = useNavigate()
  const route = matchConsoleRoute(pathname)
  const admin = profile.is_global_admin && adminMode && route?.admin === true
  const api = useMemo(
    () => createAPI(token, admin ? "admin" : "user"),
    [token, admin]
  )

  if (!route || (route.admin && !admin)) {
    return <Navigate to="/apps" replace />
  }
  const path = consolePath(route)
  if (pathname !== path) return <Navigate to={path + search} replace />

  return (
    <Suspense fallback={<Skeleton className="m-4 h-12 w-48" />}>
      <TooltipProvider>
        <SidebarProvider>
          <Console
            key={path + search}
            api={api}
            profile={profile}
            route={route}
            onAdminModeChange={(enabled) => {
              if (enabled && !profile.is_global_admin) return
              if (enabled) sessionStorage.setItem(adminModeKey, profile.user_id)
              else sessionStorage.removeItem(adminModeKey)
              setAdminMode(enabled)
              void navigate(consolePath({ admin: enabled, tab: "apps" }), {
                replace: true,
              })
            }}
            onLogout={onLogout}
          />
        </SidebarProvider>
      </TooltipProvider>
    </Suspense>
  )
}
