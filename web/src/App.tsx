import { useEffect, useMemo, useState } from "react"
import { UserManager, WebStorageStateStore } from "oidc-client-ts"
import { Cable, LogIn, LogOut } from "lucide-react"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { createAPI, type User } from "@/lib/api"
import { Console } from "@/Console"

type Session = { manager: UserManager; token?: string; profile?: User }
type Discovery = {
  authority: string
  client_id: string
  audience: string
  audience_parameter?: "resource" | "audience"
  discovery_url?: string
}

async function startSession(): Promise<Session> {
  const response = await fetch("/lark-gateway/config.json", {
    cache: "no-store",
  })
  if (!response.ok) throw new Error("无法加载 OIDC 配置")
  const config: Discovery = await response.json()
  if (!config.client_id) throw new Error("部署尚未配置 OIDC 浏览器客户端")
  const redirect = location.origin + "/lark-gateway/"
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
  if (callback) history.replaceState(null, "", redirect)
  if (!auth || auth.expired) return { manager }
  const token = auth.access_token
  const profile = await createAPI(token)<User>("/me")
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
  const token = session?.token
  const api = useMemo(() => (token ? createAPI(token) : null), [token])
  useEffect(() => {
    if (!session?.token) return
    const { manager } = session
    return manager.events.addAccessTokenExpired(() => {
      sessionRequest = undefined
      void manager.removeUser().then(() => setSession({ manager }))
    })
  }, [session])
  const profile = session?.profile

  return (
    <div className="min-h-svh bg-background text-foreground">
      <header className="border-b">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-2 font-semibold">
            <Cable className="size-5" /> lark-gateway
          </div>
          {profile && (
            <div className="flex items-center gap-2">
              <Avatar>
                <AvatarImage
                  src={profile.picture}
                  referrerPolicy="no-referrer"
                />
                <AvatarFallback>
                  {profile.nickname?.slice(0, 1) ?? "U"}
                </AvatarFallback>
              </Avatar>
              <span className="hidden text-sm sm:inline">
                {profile.nickname ?? profile.email ?? "已登录"}
              </span>
              <Button
                variant="ghost"
                size="sm"
                onClick={() =>
                  void session.manager
                    .removeUser()
                    .then(() => location.reload())
                }
              >
                <LogOut /> 退出
              </Button>
            </div>
          )}
        </div>
      </header>
      {api && profile ? (
        <Console api={api} profile={profile} />
      ) : (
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
                      .signinRedirect()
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
      )}
    </div>
  )
}
