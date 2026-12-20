import { lazy, Suspense, useEffect, useMemo, useState } from "react"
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
import { APIError, createAPI, sessionExpiredEvent, type User } from "@/lib/api"
import { operationsById } from "@/lib/openapi.generated"
import { consolePath, matchConsoleRoute } from "@/lib/console-routes"

const Console = lazy(() => import("@/Console"))
const consoleBase = "/lark-gateway"
const adminModeKey = "lark-gateway.adminModeUser"

async function currentProfile() {
  try {
    return await createAPI()("getCurrentUser", {})
  } catch (error) {
    if (error instanceof APIError && error.status === 401) {
      sessionStorage.removeItem(adminModeKey)
      return null
    }
    throw error
  }
}

let sessionRequest: Promise<User | null> | undefined

export default function App() {
  const [profile, setProfile] = useState<User | null>()
  const [error, setError] = useState("")
  const [loginFailed] = useState(
    () =>
      location.pathname === consoleBase + "/" &&
      new URLSearchParams(location.search).get("login") === "failed"
  )
  const loginURL =
    operationsById.startBrowserLogin[1] +
    "?" +
    new URLSearchParams({ return_to: location.pathname + location.search })
  useEffect(() => {
    let cancelled = false
    sessionRequest ??= currentProfile()
    sessionRequest
      .then((value) => {
        if (!cancelled) setProfile(value)
      })
      .catch((err: Error) => {
        if (!cancelled) setError(err.message)
      })
    return () => {
      cancelled = true
    }
  }, [])
  useEffect(() => {
    if (!profile) return
    const onExpired = () => {
      sessionStorage.removeItem(adminModeKey)
      sessionRequest = undefined
      setProfile(null)
    }
    window.addEventListener(sessionExpiredEvent, onExpired)
    return () => window.removeEventListener(sessionExpiredEvent, onExpired)
  }, [profile])

  function logout() {
    sessionStorage.removeItem(adminModeKey)
    const form = document.createElement("form")
    form.method = "post"
    form.action = operationsById.logoutBrowser[1]
    document.body.append(form)
    form.submit()
  }

  if (profile) {
    return (
      <BrowserRouter basename={consoleBase}>
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        <ConsoleSession
          key={profile.user_id}
          profile={profile}
          onLogout={logout}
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
            {(error || loginFailed) && (
              <Alert className="mb-4" variant="destructive">
                <AlertDescription>
                  {error || "登录未完成，请重试。"}
                </AlertDescription>
              </Alert>
            )}
            {profile === undefined && !error ? (
              <Skeleton className="h-8 w-24" />
            ) : (
              <Button asChild>
                <a href={loginURL}>
                  <LogIn /> 登录
                </a>
              </Button>
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  )
}

function ConsoleSession({
  profile,
  onLogout,
}: {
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
  const api = useMemo(() => createAPI(admin ? "admin" : "user"), [admin])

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
