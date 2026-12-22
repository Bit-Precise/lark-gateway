import {
  useCallback,
  useEffect,
  useId,
  lazy,
  Suspense,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react"
import {
  ArrowLeft,
  Cable,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  CircleMinus,
  ClipboardList,
  Layers,
  LogOut,
  Moon,
  Plus,
  RefreshCw,
  ScrollText,
  Server,
  Shield,
  Sun,
  UserRound,
  Users,
} from "lucide-react"
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom"
import type { components } from "@/lib/openapi.generated"
import { DateTimeFilter } from "@/components/date-time-filter"
import { useTheme } from "@/components/theme-provider"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { ScrollArea } from "@/components/ui/scroll-area"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar"
import { Switch } from "@/components/ui/switch"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import {
  Trace,
  TraceCollapsible,
  TraceCollapsibleContent,
  TraceCollapsibleTrigger,
  TraceDescription,
  TraceIcon,
  TraceLine,
  TraceTitle,
} from "@/components/ui/trace"
import type { operations } from "@/lib/openapi.generated"
import {
  consolePath,
  matchConsoleRoute,
  type ConsoleRoute,
} from "@/lib/console-routes"
import {
  type API,
  type App,
  type AppChat,
  type Consumer,
  type ConsumerOption,
  type EventAuditDetails,
  type EventAuditRecord,
  type EventAuditSummary,
  type Member,
  type Page,
  type Profile,
  type RequestAudit,
  type ResourceStatus,
  type Socket,
  type User,
} from "@/lib/api"

function useData<T>(
  load: ((signal: AbortSignal) => Promise<T>) | undefined,
  revision: number
) {
  const [result, setResult] = useState<{
    load: (signal: AbortSignal) => Promise<T>
    revision: number
    value?: T
    error?: string
  }>()
  useEffect(() => {
    if (!load) return
    const controller = new AbortController()
    load(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setResult({ load, revision, value })
      })
      .catch((error: Error) => {
        if (!controller.signal.aborted)
          setResult({ load, revision, error: error.message })
      })
    return () => controller.abort()
  }, [load, revision])
  return load && result?.load === load && result.revision === revision
    ? result
    : undefined
}

function ErrorAlert({ message }: { message: string }) {
  return (
    <Alert variant="destructive">
      <CircleAlert />
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  )
}

function Status({ value }: { value: string }) {
  const labels: Record<string, string> = {
    enabled: "启用",
    disabled: "停用",
    deleted: "已删除",
    connected: "已连接",
    connecting: "连接中",
    disconnected: "离线",
    maintainer: "维护者",
    developer: "开发者",
    mocked: "已模拟",
  }
  return (
    <Badge
      variant={
        ["enabled", "connected", "maintainer"].includes(value)
          ? "default"
          : "secondary"
      }
    >
      {labels[value] ?? value}
    </Badge>
  )
}

function Person({ person }: { person: Profile }) {
  return (
    <div className="flex items-center gap-3">
      <Avatar>
        <AvatarImage src={person.picture} referrerPolicy="no-referrer" />
        <AvatarFallback>{person.nickname?.slice(0, 1) ?? "U"}</AvatarFallback>
      </Avatar>
      <div>
        <div className="font-medium">
          {person.nickname ?? person.email ?? person.user_id}
        </div>
        <div className="text-xs text-muted-foreground">
          {person.email ?? person.user_id}
        </div>
      </div>
    </div>
  )
}

function AppIdentity({ app, compact }: { app: App; compact?: boolean }) {
  return (
    <>
      <Avatar size={compact ? "sm" : "default"}>
        <AvatarImage src={app.avatar_url} referrerPolicy="no-referrer" />
        <AvatarFallback aria-hidden="true">飞</AvatarFallback>
      </Avatar>
      <span className="truncate">{app.app_name ?? app.app_id}</span>
    </>
  )
}

type Column<T> = { title: string; render: (item: T) => ReactNode }
type Pagination = { page: number; page_size: number }
type Filters = Record<string, string | undefined>
type LoadPage<T> = (query: Pagination, signal: AbortSignal) => Promise<Page<T>>
type SearchPage<T> = (
  query: Pagination,
  filters: Filters,
  signal: AbortSignal
) => Promise<Page<T>>

async function loadChoices<T>(load: LoadPage<T>, signal: AbortSignal) {
  const choices: T[] = []
  for (let page = 1; ; page++) {
    signal.throwIfAborted()
    const result = await load({ page, page_size: 100 }, signal)
    choices.push(...result.data)
    if (page * result.page_size >= result.total) return choices
  }
}

function Collection<T>({
  load,
  revision,
  columns,
  rowKey,
}: {
  load: LoadPage<T>
  revision: number
  columns: Column<T>[]
  rowKey: (row: T) => string
}) {
  const [page, setPage] = useState(1)
  const request = useCallback(
    (signal: AbortSignal) => load({ page, page_size: 20 }, signal),
    [load, page]
  )
  const result = useData(request, revision)
  const value = result?.value
  const pages = value
    ? Math.max(1, Math.ceil(value.total / value.page_size))
    : 1
  function jump(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const target = Number(new FormData(event.currentTarget).get("page"))
    if (Number.isInteger(target) && target >= 1 && target <= pages)
      setPage(target)
  }
  return (
    <div className="space-y-3">
      {result?.error && <ErrorAlert message={result.error} />}
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              {columns.map((column) => (
                <TableHead key={column.title}>{column.title}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {value?.data.map((row) => (
              <TableRow key={rowKey(row)}>
                {columns.map((column) => (
                  <TableCell key={column.title}>{column.render(row)}</TableCell>
                ))}
              </TableRow>
            ))}
            {!value && !result?.error && (
              <TableRow>
                <TableCell colSpan={columns.length}>
                  <Skeleton className="h-9 w-full" />
                </TableCell>
              </TableRow>
            )}
            {value?.data.length === 0 && (
              <TableRow>
                <TableCell
                  colSpan={columns.length}
                  className="h-24 text-center text-muted-foreground"
                >
                  暂无记录
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {value && (
        <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
          <span>
            共 {value.total} 条 · 第 {value.page} / {pages} 页
          </span>
          <form onSubmit={jump} className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              disabled={page <= 1}
              onClick={() => setPage(page - 1)}
              aria-label="上一页"
            >
              <ChevronLeft />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              disabled={page >= pages}
              onClick={() => setPage(page + 1)}
              aria-label="下一页"
            >
              <ChevronRight />
            </Button>
            <Input
              key={page}
              type="number"
              name="page"
              min="1"
              max={pages}
              defaultValue={page}
              className="w-20"
              aria-label="页码"
            />
            <Button type="submit" variant="outline" size="sm">
              跳转
            </Button>
          </form>
        </div>
      )}
    </div>
  )
}

type Choice = {
  value: string
  label: ReactNode
  description?: ReactNode
}

function ChoiceList({
  options,
  selected,
  onChange,
  className = "h-32",
}: {
  options: Choice[]
  selected: string[]
  onChange: (value: string, checked: boolean) => void
  className?: string
}) {
  const id = useId()
  if (options.length === 0) return null
  return (
    <ScrollArea className={`rounded-md border ${className}`}>
      <FieldGroup className="gap-3 p-3">
        {options.map(({ value, label, description }, index) => {
          const row = `${id}-${index}`
          return (
            <Field orientation="horizontal" key={value}>
              <Checkbox
                id={row}
                checked={selected.includes(value)}
                onCheckedChange={(checked) => onChange(value, checked === true)}
                aria-describedby={
                  description ? row + "-description" : undefined
                }
              />
              <FieldContent>
                <FieldLabel htmlFor={row}>{label}</FieldLabel>
                {description && (
                  <FieldDescription
                    id={row + "-description"}
                    className="wrap-anywhere"
                  >
                    {description}
                  </FieldDescription>
                )}
              </FieldContent>
            </Field>
          )
        })}
      </FieldGroup>
    </ScrollArea>
  )
}

function SearchInput({
  label,
  query,
  onChange,
}: {
  label: string
  query: string
  onChange: (value: string) => void
}) {
  return (
    <Input
      type="search"
      aria-label={label}
      placeholder={label}
      value={query}
      onChange={(event) => onChange(event.target.value)}
      onKeyDown={(event) => {
        if (event.key === "Enter" && !event.nativeEvent.isComposing) {
          event.preventDefault()
        }
      }}
    />
  )
}

function PermissionChoices({
  name,
  label,
  options,
  initial = [],
  loading,
  warning,
  listClassName,
}: {
  name: string
  label: string
  options: ConsumerOption[]
  initial?: string[]
  loading: boolean
  warning?: string
  listClassName?: string
}) {
  const [query, setQuery] = useState("")
  const [selected, setSelected] = useState<ConsumerOption[]>(() =>
    initial.map((value) => ({ value, description: "已配置" }))
  )
  const term = query.trim().toLowerCase()
  const byValue = new Map(options.map((option) => [option.value, option]))
  for (const value of initial) {
    if (!byValue.has(value))
      byValue.set(value, { value, description: "已配置" })
  }
  for (const option of selected) {
    if (!byValue.has(option.value)) byValue.set(option.value, option)
  }
  const selectedValues = selected.map((option) => option.value)
  const selectedSet = new Set(selectedValues)
  const candidates = [...byValue.values()]
  const matches = candidates.filter(({ value, label, description }) =>
    [value, label, description].some((part) =>
      part?.toLowerCase().includes(term)
    )
  )
  const allSelected =
    matches.length > 0 &&
    matches.every((option) => selectedSet.has(option.value))
  function toggleAll() {
    const matchedValues = new Set(matches.map((option) => option.value))
    setSelected((previous) => {
      const rest = previous.filter((option) => !matchedValues.has(option.value))
      return allSelected ? rest : [...rest, ...matches]
    })
  }
  const rows = [
    ...selected.map((option) => byValue.get(option.value) ?? option),
    ...matches.filter((option) => !selectedSet.has(option.value)),
  ].map(({ value, label, description }) => ({
    value,
    label: <span className="wrap-anywhere">{label ?? value}</span>,
    description: label
      ? [value, description].filter(Boolean).join(" · ")
      : description,
  }))
  return (
    <FieldSet className="min-w-0 gap-2">
      <FieldLegend variant="label">{label}</FieldLegend>
      <div className="flex flex-wrap items-center gap-2">
        <div className="min-w-0 flex-1">
          <SearchInput
            label={`搜索${label}`}
            query={query}
            onChange={setQuery}
          />
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={loading || matches.length === 0}
          onClick={toggleAll}
        >
          {allSelected ? "取消全选" : "全选"}
          {term ? "搜索结果" : ""}
        </Button>
      </div>
      {loading && (
        <Skeleton aria-label={`正在读取${label}`} className="h-9 w-full" />
      )}
      {warning && <FieldDescription role="status">{warning}</FieldDescription>}
      {!loading && !warning && matches.length === 0 && (
        <FieldDescription>
          {term ? "没有匹配的候选项" : "暂无候选项"}
        </FieldDescription>
      )}
      <ChoiceList
        className={listClassName}
        options={rows}
        selected={selectedValues}
        onChange={(value, checked) => {
          setSelected((previous) =>
            checked
              ? [...previous, byValue.get(value) ?? { value }]
              : previous.filter((item) => item.value !== value)
          )
        }}
      />
      {selectedValues.map((value) => (
        <input key={value} type="hidden" name={name} value={value} />
      ))}
    </FieldSet>
  )
}

function ConsumerPermissions({
  api,
  appId,
  consumer,
}: {
  api: API
  appId: string
  consumer?: Consumer
}) {
  const [revision, setRevision] = useState(0)
  const load = useCallback(
    (signal: AbortSignal) =>
      api("adminGetConsumerOptions", {
        path: { appId },
        signal,
      }),
    [api, appId]
  )
  const result = useData(load, revision)
  const options = result?.value
  const scopesUnavailable = options?.scopes === null || result?.error
  const listClassName = consumer ? undefined : "h-40 lg:h-56"
  return (
    <div className="space-y-4">
      <FieldGroup
        className={consumer ? undefined : "grid gap-4 lg:grid-cols-2"}
      >
        <PermissionChoices
          name="scopes"
          label="飞书 scopes"
          options={options?.scopes ?? []}
          initial={consumer?.scopes}
          loading={!result}
          listClassName={listClassName}
          warning={
            scopesUnavailable
              ? "暂时无法读取飞书权限，已选项仍可保存。"
              : undefined
          }
        />
        <PermissionChoices
          name="events"
          label="事件类型"
          options={options?.event_types ?? []}
          initial={consumer?.event_types}
          loading={!result}
          listClassName={listClassName}
        />
      </FieldGroup>
      {scopesUnavailable && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setRevision((value) => value + 1)}
        >
          重新读取飞书候选项
        </Button>
      )}
    </div>
  )
}

function MaintainerChoices({ load }: { load: SearchPage<User> }) {
  const [query, setQuery] = useState("")
  const [search, setSearch] = useState("")
  const [page, setPage] = useState(1)
  const [revision, setRevision] = useState(0)
  const [selected, setSelected] = useState<User[]>([])
  useEffect(() => {
    const next = query.trim()
    if (search === next) return
    const timer = window.setTimeout(() => {
      setSearch(next)
      setPage(1)
    }, 250)
    return () => window.clearTimeout(timer)
  }, [query, search])
  const request = useCallback(
    (signal: AbortSignal) =>
      load({ page, page_size: 10 }, { query: search || undefined }, signal),
    [load, page, search]
  )
  const state = useData(request, revision)
  const result = query.trim() === search ? state : undefined
  const value = result?.value
  const visible = [
    ...selected.filter(
      (user) => !value?.data.some((item) => item.user_id === user.user_id)
    ),
    ...(value?.data ?? []),
  ]
  const pages = Math.max(
    1,
    Math.ceil((value?.total ?? 0) / (value?.page_size ?? 10))
  )
  return (
    <FieldSet className="gap-2">
      <FieldLegend variant="label">初始维护者</FieldLegend>
      <FieldDescription>留空时由创建者担任维护者。</FieldDescription>
      <SearchInput
        label="按昵称或邮箱搜索用户"
        query={query}
        onChange={setQuery}
      />
      {!result && <Skeleton aria-label="正在搜索用户" className="h-9 w-full" />}
      {result?.error && (
        <>
          <ErrorAlert message={result.error} />
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setRevision((next) => next + 1)}
          >
            重试用户搜索
          </Button>
        </>
      )}
      {value?.data.length === 0 && (
        <FieldDescription>没有匹配的用户</FieldDescription>
      )}
      <ChoiceList
        className="h-40"
        options={visible.map((person) => {
          const nickname = person.nickname?.trim()
          return {
            value: person.user_id,
            label: (
              <>
                <Avatar size="sm">
                  <AvatarImage
                    src={person.picture}
                    referrerPolicy="no-referrer"
                  />
                  <AvatarFallback>
                    {nickname?.slice(0, 1) || "U"}
                  </AvatarFallback>
                </Avatar>
                <span className="wrap-anywhere">
                  {nickname || "未设置昵称"}
                </span>
              </>
            ),
          }
        })}
        selected={selected.map((person) => person.user_id)}
        onChange={(id, checked) => {
          const person = visible.find((item) => item.user_id === id)
          if (!person) return
          setSelected((previous) =>
            checked
              ? [...previous, person]
              : previous.filter((item) => item.user_id !== id)
          )
        }}
      />
      {pages > 1 && (
        <div className="flex items-center justify-between gap-2">
          <FieldDescription>
            第 {page} / {pages} 页
          </FieldDescription>
          <div className="flex gap-2">
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="用户上一页"
              disabled={page <= 1}
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeft />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="用户下一页"
              disabled={page >= pages}
              onClick={() => setPage(page + 1)}
            >
              <ChevronRight />
            </Button>
          </div>
        </div>
      )}
      {selected.map(({ user_id }) => (
        <input key={user_id} type="hidden" name="maintainers" value={user_id} />
      ))}
    </FieldSet>
  )
}

type Editor = {
  title: string
  description?: string
  fields?: ReactNode
  button?: string
  destructive?: boolean
  wide?: boolean
  run: (data: FormData) => Promise<{ app_secret?: string } | undefined>
}

function EditDialog({
  editor,
  onClose,
  updated,
}: {
  editor: Editor
  onClose: () => void
  updated: () => void
}) {
  const [error, setError] = useState("")
  const [saving, setSaving] = useState(false)
  const [secret, setSecret] = useState("")
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    setSaving(true)
    setError("")
    try {
      const result = await editor.run(data)
      updated()
      if (result?.app_secret) setSecret(result.app_secret)
      else onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : "操作失败")
    } finally {
      setSaving(false)
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !saving) onClose()
      }}
    >
      <DialogContent
        className={
          editor.wide && !secret
            ? "max-h-[90svh] overflow-y-auto sm:max-w-xl"
            : "max-h-[90svh] overflow-y-auto"
        }
      >
        <DialogHeader>
          <DialogTitle>
            {secret ? "消费者 App Secret" : editor.title}
          </DialogTitle>
          <DialogDescription>
            {secret
              ? "请现在复制并安全保存。关闭后可通过轮换生成新凭据。"
              : (editor.description ?? "填写后提交。")}
          </DialogDescription>
        </DialogHeader>
        {secret ? (
          <div className="space-y-3">
            <SecretValue secret={secret} />
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>
                关闭
              </Button>
            </DialogFooter>
          </div>
        ) : (
          <form className="space-y-4" onSubmit={save}>
            {editor.fields}
            {error && <ErrorAlert message={error} />}
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={saving}
                onClick={onClose}
              >
                取消
              </Button>
              <Button
                type="submit"
                variant={editor.destructive ? "destructive" : "default"}
                disabled={saving}
              >
                {saving ? "提交中…" : (editor.button ?? "保存")}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function SecretValue({ secret }: { secret: string }) {
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState("")
  async function copy() {
    try {
      await navigator.clipboard.writeText(secret)
      setCopied(true)
      setError("")
    } catch {
      setCopied(false)
      setError("复制失败，请手动复制")
    }
  }
  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        <Input
          readOnly
          value={secret}
          aria-label="App Secret"
          className="min-w-0 font-mono"
        />
        <Button type="button" variant="outline" onClick={() => void copy()}>
          {copied ? "已复制" : "复制"}
        </Button>
      </div>
      <span className="sr-only" role="status">
        {copied ? "已复制" : ""}
      </span>
      {error && <ErrorAlert message={error} />}
    </div>
  )
}

function TextField({
  name,
  label,
  value,
  required,
  type = "text",
}: {
  name: string
  label: string
  value?: string
  required?: boolean
  type?: string
}) {
  const id = "field-" + name
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        name={name}
        defaultValue={value}
        required={required}
        type={type}
      />
    </Field>
  )
}
function Options({
  name,
  label,
  value,
  options,
}: {
  name: string
  label: string
  value: string
  options: [string, string][]
}) {
  const id = "field-" + name
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Select name={name} defaultValue={value}>
        <SelectTrigger id={id}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {options.map(([key, text]) => (
            <SelectItem key={key} value={key}>
              {text}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
}

function selectedStatus(data: FormData): ResourceStatus {
  return data.get("status") === "disabled" ? "disabled" : "enabled"
}

function statusField(value = "enabled") {
  return (
    <Options
      name="status"
      label="状态"
      value={value}
      options={[
        ["enabled", "启用"],
        ["disabled", "停用"],
      ]}
    />
  )
}
function roleField(value = "developer") {
  return (
    <Options
      name="role"
      label="角色"
      value={value}
      options={[
        ["maintainer", "维护者"],
        ["developer", "开发者"],
      ]}
    />
  )
}

function ConsumerBasics({ consumer }: { consumer?: Consumer }) {
  return (
    <>
      <TextField
        name="name"
        label="消费者名称"
        value={consumer?.consumer_name}
        required
      />
      {statusField(consumer?.status)}
      <Field>
        <div className="flex items-center gap-3">
          <Switch
            name="mock_writes"
            defaultChecked={consumer?.mock_writes}
            id="mock-writes"
            aria-describedby="mock-writes-description"
          />
          <FieldLabel htmlFor="mock-writes">Mock 写操作</FieldLabel>
        </div>
        <FieldDescription id="mock-writes-description">
          发送消息、回复消息及更新卡片时返回模拟响应，无需调用飞书。
        </FieldDescription>
      </Field>
    </>
  )
}

function ChatChoices({
  api,
  appId,
  selected,
  onChange,
}: {
  api: API
  appId: string
  selected: string[]
  onChange: (id: string, checked: boolean) => void
}) {
  const [query, setQuery] = useState("")
  const [search, setSearch] = useState("")
  const [page, setPage] = useState(1)
  const [revision, setRevision] = useState(0)
  const [known, setKnown] = useState<Record<string, AppChat>>({})
  useEffect(() => {
    const next = query.trim()
    if (search === next) return
    const timer = window.setTimeout(() => {
      setSearch(next)
      setPage(1)
    }, 250)
    return () => window.clearTimeout(timer)
  }, [query, search])
  const request = useCallback(
    (signal: AbortSignal) =>
      api("adminListAppChats", {
        path: { appId },
        query: {
          query: search || undefined,
          page,
          page_size: 20,
        },
        signal,
      }),
    [api, appId, page, search]
  )
  const state = useData(request, revision)
  const result = query.trim() === search ? state : undefined
  const value = result?.value
  const chats = value?.data ?? []
  const pageCount = value
    ? Math.max(1, Math.ceil(value.total / value.page_size))
    : 1
  const visible = new Map(chats.map((chat) => [chat.chat_id, chat]))
  const choices = [
    ...Array.from(new Set(selected))
      .filter((id) => !visible.has(id))
      .map((id) => known[id] ?? { chat_id: id, name: "" }),
    ...chats,
  ]
  return (
    <FieldSet className="gap-2">
      <FieldLegend variant="label">允许的群聊</FieldLegend>
      <SearchInput label="按群名或群 ID 搜索" query={query} onChange={setQuery} />
      {!result && <Skeleton aria-label="正在读取群聊" className="h-9 w-full" />}
      {result?.error && (
        <div className="space-y-2">
          <ErrorAlert message={result.error} />
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setRevision((value) => value + 1)}
          >
            重试群聊查询
          </Button>
        </div>
      )}
      {result?.value && chats.length === 0 && (
        <FieldDescription>没有匹配的群聊</FieldDescription>
      )}
      <ChoiceList
        className="h-56"
        selected={selected}
        options={choices.map((chat) => ({
          value: chat.chat_id,
          label: (
            <>
              <Avatar size="sm">
                <AvatarImage
                  src={chat.avatar_url}
                  referrerPolicy="no-referrer"
                />
                <AvatarFallback>
                  {Array.from(chat.name)[0] || "群"}
                </AvatarFallback>
              </Avatar>
              <span className="wrap-anywhere">{chat.name || chat.chat_id}</span>
            </>
          ),
          description: chat.description ? (
            <>
              <span
                className="line-clamp-2 whitespace-pre-line"
                title={chat.description}
              >
                {chat.description}
              </span>
              {chat.name && <span className="block">{chat.chat_id}</span>}
            </>
          ) : chat.name ? (
            chat.chat_id
          ) : undefined,
        }))}
        onChange={(id, checked) => {
          const chat = visible.get(id)
          if (checked && chat) setKnown((value) => ({ ...value, [id]: chat }))
          onChange(id, checked)
        }}
      />
      <div className="flex items-center justify-between gap-2">
        <FieldDescription>已选择 {new Set(selected).size} 个群</FieldDescription>
        {(page > 1 || pageCount > 1) && (
          <div className="flex items-center gap-2">
            <FieldDescription>第 {page} / {pageCount} 页</FieldDescription>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="群聊上一页"
              disabled={page === 1}
              onClick={() => setPage(page - 1)}
            >
              <ChevronLeft />
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon-sm"
              aria-label="群聊下一页"
              disabled={page >= pageCount}
              onClick={() => setPage(page + 1)}
            >
              <ChevronRight />
            </Button>
          </div>
        )}
      </div>
    </FieldSet>
  )
}

type ChatRule = components["schemas"]["AllowedChatRule"]

function ChatRulesEditor({ initial }: { initial: ChatRule[] }) {
  const nextRule = useRef(initial.length)
  const [rules, setRules] = useState(() =>
    initial.map((rule, id) => ({ id, rule }))
  )
  const fieldSetId = useId()
  function updateRule(id: number, change: (rule: ChatRule) => ChatRule) {
    setRules((value) =>
      value.map((entry) =>
        entry.id === id ? { id, rule: change(entry.rule) } : entry
      )
    )
  }
  const newCondition = (): ChatRule["conditions"][number] => ({
    field: "bot_member_open_ids",
    operator: "contains",
    value: "",
  })

  return (
    <FieldSet className="gap-3">
      <FieldLegend variant="label">入群自动授权规则</FieldLegend>
      <FieldDescription>
        收到机器人进群事件时检查该群。满足任意一条启用规则的全部条件后，自动加入白名单。
      </FieldDescription>
      <input
        type="hidden"
        name="allowed_chat_rules"
        value={JSON.stringify(rules.map(({ rule }) => rule))}
      />
      {rules.map(({ id, rule }) => {
        const key = fieldSetId + "-" + id
        return (
          <div key={id} className="grid gap-3 rounded-md border p-3">
            <Field>
              <FieldLabel htmlFor={key + "-name"}>规则名称</FieldLabel>
              <Input
                id={key + "-name"}
                value={rule.name}
                required
                maxLength={128}
                onChange={(event) => {
                  const name = event.target.value
                  updateRule(id, (value) => ({ ...value, name }))
                }}
              />
            </Field>
            <Field orientation="horizontal">
              <Switch
                id={key + "-enabled"}
                checked={rule.enabled}
                onCheckedChange={(enabled) =>
                  updateRule(id, (value) => ({ ...value, enabled }))
                }
              />
              <FieldLabel htmlFor={key + "-enabled"}>启用</FieldLabel>
            </Field>
            {rule.conditions.map((condition, index) => (
              <Field key={index}>
                <FieldLabel htmlFor={key + "-bot-" + index}>
                  群内机器人 Open ID
                </FieldLabel>
                <div className="flex gap-2">
                  <Input
                    id={key + "-bot-" + index}
                    value={condition.value}
                    placeholder="ou_…"
                    pattern="ou_[A-Za-z0-9_\-]{1,128}"
                    required
                    onChange={(event) => {
                      const botID = event.target.value
                      updateRule(id, (value) => ({
                        ...value,
                        conditions: value.conditions.map((item, i) =>
                          i === index ? { ...item, value: botID } : item
                        ),
                      }))
                    }}
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={rule.conditions.length === 1}
                    onClick={() =>
                      updateRule(id, (value) => ({
                        ...value,
                        conditions: value.conditions.filter(
                          (_, i) => i !== index
                        ),
                      }))
                    }
                  >
                    移除条件
                  </Button>
                </div>
              </Field>
            ))}
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={rule.conditions.length >= 16}
                onClick={() =>
                  updateRule(id, (value) => ({
                    ...value,
                    conditions: [...value.conditions, newCondition()],
                  }))
                }
              >
                添加条件
              </Button>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                onClick={() =>
                  setRules((value) => value.filter((entry) => entry.id !== id))
                }
              >
                移除规则
              </Button>
            </div>
          </div>
        )
      })}
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="self-start"
        disabled={rules.length >= 32}
        onClick={() => {
          const id = nextRule.current++
          setRules((value) => [
            ...value,
            {
              id,
              rule: { name: "", enabled: true, conditions: [newCondition()] },
            },
          ])
        }}
      >
        <Plus /> 添加规则
      </Button>
    </FieldSet>
  )
}

function ConsumerChatAccess({
  api,
  appId,
  consumer,
}: {
  api: API
  appId: string
  consumer?: Consumer
}) {
  const [restricted, setRestricted] = useState(
    consumer?.allowed_chat_ids != null
  )
  const [chatIds, setChatIds] = useState<string[]>(
    consumer?.allowed_chat_ids ?? []
  )
  return (
    <FieldGroup className="gap-4">
      <Field orientation="horizontal">
        <Switch
          name="restrict_chats"
          checked={restricted}
          onCheckedChange={setRestricted}
          id="restrict-chats"
        />
        <FieldLabel htmlFor="restrict-chats">限制可访问的指定群聊</FieldLabel>
      </Field>
      {restricted && (
        <>
          <ChatChoices
            api={api}
            appId={appId}
            selected={chatIds}
            onChange={(id, checked) =>
              setChatIds((selected) =>
                checked ? [...selected, id] : selected.filter((chat) => chat !== id)
              )
            }
          />
          {chatIds.map((id) => (
            <input key={id} type="hidden" name="allowed_chat_ids" value={id} />
          ))}
        </>
      )}
      <ChatRulesEditor initial={consumer?.allowed_chat_rules ?? []} />
      <Field orientation="horizontal" hidden={restricted}>
        <Switch
          name="respond"
          defaultChecked={consumer?.allow_websocket_response}
          id="respond"
        />
        <FieldLabel htmlFor="respond">允许 WebSocket 回包</FieldLabel>
      </Field>
    </FieldGroup>
  )
}

function consumerPolicy(data: FormData, consumer?: Consumer) {
  const name = String(data.get("name") ?? "")
  if (!name.trim() || Array.from(name).length > 128) {
    throw new Error("消费者名称须包含非空白字符，且最多 128 个字符。")
  }
  const restricted = data.get("restrict_chats") === "on"
  const rules = JSON.parse(
    String(data.get("allowed_chat_rules") ?? "[]")
  ) as ChatRule[]
  if (!restricted && rules.some((rule) => rule.enabled)) {
    throw new Error("请先开启群聊白名单，再启用入群自动授权规则。")
  }
  const chatIDs = restricted
    ? data.getAll("allowed_chat_ids").map(String)
    : null
  const chatIDsChanged =
    !consumer ||
    JSON.stringify(chatIDs) !== JSON.stringify(consumer.allowed_chat_ids)
  return {
    consumer_name: name,
    status: selectedStatus(data),
    scopes: data.getAll("scopes").map(String),
    event_types: data.getAll("events").map(String),
    allow_websocket_response: !restricted && data.get("respond") === "on",
    mock_writes: data.get("mock_writes") === "on",
    ...(chatIDsChanged ? { allowed_chat_ids: chatIDs } : {}),
    allowed_chat_rules: rules,
  }
}

function CreateConsumerPage({
  api,
  app,
  appPath,
  loadUsers,
}: {
  api: API
  app: App
  appPath: string
  loadUsers: SearchPage<User>
}) {
  const [error, setError] = useState("")
  const [saving, setSaving] = useState(false)
  const [issued, setIssued] = useState<{ consumerId: string; secret: string }>()
  const submitting = useRef(false)
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    if (issued) heading.current?.focus()
  }, [issued])

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (submitting.current) return
    const data = new FormData(event.currentTarget)
    const maintainers = data.getAll("maintainers").map(String)
    submitting.current = true
    setSaving(true)
    setError("")
    try {
      const result = await api("createConsumer", {
        path: { appId: app.app_id },
        body: {
          ...consumerPolicy(data),
          maintainer_user_ids: maintainers.length ? maintainers : undefined,
        },
      })
      setIssued({
        consumerId: result.consumer.consumer_id,
        secret: result.app_secret,
      })
    } catch (err) {
      setError(err instanceof Error ? err.message : "创建失败")
    } finally {
      submitting.current = false
      setSaving(false)
    }
  }

  return (
    <div className="max-w-5xl space-y-5">
      <div>
        <h1 ref={heading} tabIndex={-1} className="text-xl font-semibold">
          {issued ? "消费者已创建" : "创建消费者"}
        </h1>
        <p className="text-sm text-muted-foreground">
          {app.app_name ?? app.app_id}
        </p>
      </div>
      {issued ? (
        <Card aria-label="消费者 App Secret">
          <CardHeader>
            <CardTitle>消费者 App Secret</CardTitle>
            <CardDescription>
              请现在复制并安全保存。离开此页后可通过轮换生成新凭据。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <SecretValue secret={issued.secret} />
          </CardContent>
          <CardFooter className="justify-end">
            <Button asChild>
              <Link
                to={consolePath({
                  admin: true,
                  tab: "consumers",
                  appId: app.app_id,
                  consumerId: issued.consumerId,
                })}
                replace
              >
                查看消费者
              </Link>
            </Button>
          </CardFooter>
        </Card>
      ) : (
        <form className="space-y-4" onSubmit={save} aria-busy={saving}>
          <Card>
            <CardHeader>
              <CardTitle>基本信息</CardTitle>
            </CardHeader>
            <CardContent>
              <FieldGroup className="grid gap-4 sm:grid-cols-2">
                <ConsumerBasics />
              </FieldGroup>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>权限与订阅</CardTitle>
            </CardHeader>
            <CardContent>
              <ConsumerPermissions api={api} appId={app.app_id} />
            </CardContent>
          </Card>
          <div className="grid items-start gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>群聊与 WebSocket</CardTitle>
              </CardHeader>
              <CardContent>
                <ConsumerChatAccess api={api} appId={app.app_id} />
              </CardContent>
            </Card>
            <Card>
              <CardContent>
                <MaintainerChoices load={loadUsers} />
              </CardContent>
            </Card>
          </div>
          {error && <ErrorAlert message={error} />}
          <div className="flex justify-end gap-2">
            {!saving && (
              <Button variant="outline" asChild>
                <Link to={appPath}>取消</Link>
              </Button>
            )}
            <Button type="submit" disabled={saving}>
              {saving ? "创建中…" : "创建消费者"}
            </Button>
          </div>
        </form>
      )}
    </div>
  )
}

const date = (value?: string | number | null) =>
  typeof value === "string" ? new Date(value).toLocaleString() : "—"

function SocketCard({ socket }: { socket: Socket }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center justify-between">
          WebSocket <Status value={socket.state} />
        </CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
          {[
            ["连接 ID", socket.connection?.connection_id],
            ["客户端 IP", socket.connection?.client_ip],
            ["User-Agent", socket.connection?.user_agent],
            ["建立时间", date(socket.connection?.connected_at)],
            ["最近心跳", date(socket.connection?.last_ping_at)],
            ["最近断开", date(socket.last_disconnected_at)],
          ].map(([key, value]) => (
            <div key={key}>
              <dt className="text-muted-foreground">{key}</dt>
              <dd className="break-all">{value || "—"}</dd>
            </div>
          ))}
        </dl>
      </CardContent>
    </Card>
  )
}

function SearchTable<T>({
  load,
  revision,
  fields,
  dateRange = false,
  columns,
  rowKey,
}: {
  load: SearchPage<T>
  revision: number
  fields: [string, string][]
  dateRange?: boolean
  columns: Column<T>[]
  rowKey: (row: T) => string
}) {
  const [filters, setFilters] = useState<Filters>({})
  const [filterError, setFilterError] = useState("")
  const request = useCallback(
    (query: Pagination, signal: AbortSignal) => load(query, filters, signal),
    [load, filters]
  )
  return (
    <div className="space-y-4">
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          const next: Filters = {}
          new FormData(event.currentTarget).forEach((value, key) => {
            const text = String(value).trim()
            if (text) next[key] = text
          })
          if (
            dateRange &&
            next.from &&
            next.to &&
            Date.parse(next.from) >= Date.parse(next.to)
          ) {
            setFilterError("截止时间须晚于起始时间。")
            return
          }
          setFilterError("")
          setFilters(next)
        }}
      >
        {dateRange && (
          <>
            <DateTimeFilter name="from" label="起始时间" />
            <DateTimeFilter name="to" label="截止时间" />
          </>
        )}
        {fields.map(([field, label]) => (
          <div className="w-44" key={field}>
            <TextField name={field} label={label} />
          </div>
        ))}
        <Button type="submit" variant="outline">
          筛选
        </Button>
      </form>
      {filterError && <ErrorAlert message={filterError} />}
      <Collection
        key={JSON.stringify(filters)}
        load={request}
        revision={revision}
        columns={columns}
        rowKey={rowKey}
      />
    </div>
  )
}

function AuditLink({
  route,
  query,
  children,
}: {
  route: ConsoleRoute
  query: URLSearchParams
  children: ReactNode
}) {
  return (
    <Button size="sm" variant="link" className="px-0 font-mono text-xs" asChild>
      <Link
        to={consolePath({ ...route, auditDetail: true }) + "?" + query}
        state={{ auditList: consolePath(route) }}
      >
        {children}
      </Link>
    </Button>
  )
}

function EventAudits({
  load,
  route,
  revision,
}: {
  load: SearchPage<EventAuditSummary>
  route: ConsoleRoute
  revision: number
}) {
  return (
    <SearchTable<EventAuditSummary>
      load={load}
      revision={revision}
      fields={[
        ["event_id", "飞书事件 ID"],
        ["event_type", "事件类型"],
        ["delivery_id", "投递 ID"],
        ["stage", "处理环节"],
      ]}
      dateRange
      rowKey={(row) => row.id}
      columns={[
        {
          title: "飞书事件 ID",
          render: (row) => {
            if (!row.event_id) return "未返回"
            const query = new URLSearchParams({ event_id: row.event_id })
            return (
              <AuditLink route={route} query={query}>
                {row.event_id}
              </AuditLink>
            )
          },
        },
        { title: "事件类型", render: (row) => row.event_type ?? "—" },
        { title: "最近处理时间", render: (row) => date(row.last_seen_at) },
        { title: "投递次数", render: (row) => row.delivery_count },
        { title: "飞书 App ID", render: (row) => <code>{row.app_id}</code> },
      ]}
    />
  )
}

function RequestAudits({
  load,
  route,
  revision,
}: {
  load: SearchPage<RequestAudit>
  route: ConsoleRoute
  revision: number
}) {
  return (
    <SearchTable<RequestAudit>
      load={load}
      revision={revision}
      fields={[
        ["request_id", "飞书请求 ID"],
        ["method", "HTTP 方法"],
        ["path_template", "路径模板"],
      ]}
      dateRange
      rowKey={(row) => row.id}
      columns={[
        {
          title: "飞书请求 ID",
          render: (row) => {
            const query = new URLSearchParams({ id: row.id })
            return (
              <AuditLink route={route} query={query}>
                {row.request_id ?? "未返回"}
              </AuditLink>
            )
          },
        },
        { title: "时间", render: (row) => date(row.started_at) },
        {
          title: "请求",
          render: (row) => `${row.method} ${row.path_template ?? ""}`,
        },
        { title: "结果", render: (row) => <Status value={row.status} /> },
        {
          title: "应用 / 消费者",
          render: (row) => (
            <div className="text-xs">
              <div>{row.app_id}</div>
              <div className="text-muted-foreground">
                {row.consumer_id ?? "—"}
              </div>
            </div>
          ),
        },
      ]}
    />
  )
}

const auditFieldLabels: Record<string, string> = {
  id: "ID",
  request_id: "飞书请求 ID",
  app_id: "飞书 App ID",
  consumer_id: "消费者 ID",
  consumer_name: "消费者",
  chat_id: "群聊 ID",
  occurred_at: "事件时间",
  started_at: "请求时间",
  event_type: "事件类型",
  event_id: "飞书事件 ID",
  transport_message_id: "传输消息 ID",
  trace_id: "Trace ID",
  stage: "处理环节",
  result: "结果",
  ack_source: "回包来源",
  ack_code: "回包状态码",
  redacted_fields: "已省略字段",
  client_ip: "客户端 IP",
  user_agent: "User-Agent",
  method: "HTTP 方法",
  path_template: "路径模板",
  status: "状态",
  http_status: "HTTP 状态码",
  upstream_http_status: "上游 HTTP 状态码",
  duration: "耗时（毫秒）",
  reason_code: "原因码",
}

function AuditDetails({
  api,
  route,
  revision,
}: {
  api: API
  route: ConsoleRoute
  revision: number
}) {
  const { admin, tab, appId, consumerId } = route
  const events = tab === "events"
  const { state, search } = useLocation()
  const params = new URLSearchParams(search)
  const id = params.get(events ? "event_id" : "id")
  const previous =
    typeof state?.auditList === "string"
      ? matchConsoleRoute(state.auditList)
      : undefined
  const listPath =
    previous?.admin === admin && previous.tab === tab && !previous.auditDetail
      ? consolePath(previous)
      : consolePath({ ...route, auditDetail: false })
  const load = useCallback(
    (signal: AbortSignal): Promise<EventAuditDetails | RequestAudit> => {
      if (!id) {
        return Promise.reject(new Error(events ? "缺少飞书事件 ID" : "缺少审计记录 ID"))
      }
      const path = { appId: appId!, consumerId: consumerId! }
      if (admin) {
        return events
          ? api("adminGetEventAudit", { path: { eventId: id }, signal })
          : api("adminGetOpenApiAudit", { path: { requestId: id }, signal })
      }
      return events
        ? api("getEventAudit", {
            path: { ...path, eventId: id },
            signal,
          })
        : api("getOpenApiAudit", {
            path: { ...path, requestId: id },
            signal,
          })
    },
    [api, admin, appId, consumerId, id, events]
  )
  const result = useData(load, revision)
  return (
    <>
      <Button variant="ghost" size="sm" asChild>
        <Link to={listPath}>
          <ArrowLeft /> {events ? "事件日志" : "请求日志"}
        </Link>
      </Button>
      <h1 className="text-xl font-semibold">
        {events ? "事件日志详情" : "请求日志详情"}
      </h1>
      {!result && <Skeleton className="h-24 w-full" />}
      {result?.error && <ErrorAlert message={result.error} />}
      {result?.value &&
        ("deliveries" in result.value ? (
          <EventTimeline event={result.value} />
        ) : (
          <Card>
            <CardContent>
              <AuditFields record={result.value} />
            </CardContent>
          </Card>
        ))}
    </>
  )
}

function AuditFields({ record }: { record: object }) {
  return (
    <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
      {Object.entries(record).map(([field, value]) => (
        <div
          key={field}
          className={field === "redacted_fields" ? "col-span-full" : undefined}
        >
          <dt className="text-muted-foreground">
            {auditFieldLabels[field] ?? field}
          </dt>
          <dd className="wrap-anywhere">
            {field === "redacted_fields" && Array.isArray(value) ? (
              <ul>
                {value.map((path: string) => (
                  <li key={path}>
                    <code>{path}</code>
                  </li>
                ))}
              </ul>
            ) : field === "occurred_at" || field === "started_at" ? (
              date(value)
            ) : (
              String(value ?? "—")
            )}
          </dd>
        </div>
      ))}
    </dl>
  )
}

const eventStageLabels: Record<EventAuditRecord["stage"], string> = {
  up_rx: "网关收到飞书事件",
  down_tx: "网关分发给消费者",
  down_rx: "网关收到消费者的回复",
  up_tx: "网关向飞书回复",
}

function isEventAuditStage(value: string): value is EventAuditRecord["stage"] {
  return Object.hasOwn(eventStageLabels, value)
}

const eventResultLabels: Record<EventAuditRecord["result"], string> = {
  received: "已接收",
  transmitted: "已发送",
  accepted: "回包已接受",
  skipped: "已跳过",
  rejected: "已拒绝",
  timeout: "超时",
  failed: "失败",
}

const RawEventJSON = lazy(() => import("@/components/raw-event-json"))

function EventTimeline({ event }: { event: EventAuditDetails }) {
  const formatTime = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    fractionalSecondDigits: 3,
  })
  return (
    <>
      <Card>
        <CardContent>
          <AuditFields
            record={{
              event_id: event.event_id,
              event_type: event.event_type,
              app_id: event.app_id,
            }}
          />
        </CardContent>
      </Card>
      {event.deliveries.map(({ delivery_id, raw_event, steps }, index) => (
        <Card key={delivery_id ?? steps[0]?.id}>
          <CardHeader>
            <CardTitle>投递 {index + 1}</CardTitle>
            {delivery_id && (
              <CardDescription className="break-all">
                <code>{delivery_id}</code>
              </CardDescription>
            )}
          </CardHeader>
          <CardContent>
            <Trace role="list">
              {steps.map((step) => {
                const error =
                  step.result === "failed" ||
                  step.result === "rejected" ||
                  step.result === "timeout"
                const ResultIcon = error
                  ? CircleAlert
                  : step.result === "skipped"
                    ? CircleMinus
                    : CircleCheck

                return (
                  <TraceCollapsible key={step.id} role="listitem">
                    <TraceCollapsibleTrigger>
                      <TraceLine status={error ? "error" : undefined}>
                        <TraceIcon>
                          <ResultIcon />
                        </TraceIcon>
                        <span className="min-w-0">
                          <TraceTitle>{eventStageLabels[step.stage]}</TraceTitle>
                          <TraceDescription className="flex flex-wrap gap-x-2 wrap-anywhere">
                            {step.consumer_id && (
                              <span title={step.consumer_id}>
                                {step.consumer_name || step.consumer_id}
                              </span>
                            )}
                            <span>{eventResultLabels[step.result]}</span>
                            <time dateTime={step.occurred_at}>
                              {formatTime.format(new Date(step.occurred_at))}
                            </time>
                            {step.ack_code !== undefined && (
                              <span>ACK {step.ack_code}</span>
                            )}
                            {step.reason_code && (
                              <code>{step.reason_code}</code>
                            )}
                            {step.ack_source === "gateway" && (
                              <span>网关自行回复</span>
                            )}
                          </TraceDescription>
                        </span>
                      </TraceLine>
                    </TraceCollapsibleTrigger>
                    <TraceCollapsibleContent>
                      <AuditFields record={step} />
                      {step.stage === "up_rx" && raw_event && (
                        <Suspense fallback={<Skeleton className="mt-4 h-24" />}>
                          <RawEventJSON raw={raw_event} />
                        </Suspense>
                      )}
                    </TraceCollapsibleContent>
                  </TraceCollapsible>
                )
              })}
            </Trace>
          </CardContent>
        </Card>
      ))}
    </>
  )
}

function ResourceSection({
  route,
  revision,
  loadApps,
  loadConsumers,
  loadEvents,
  loadRequests,
}: {
  route: ConsoleRoute
  revision: number
  loadApps: LoadPage<App>
  loadConsumers: LoadPage<Consumer>
  loadEvents: SearchPage<EventAuditSummary>
  loadRequests: SearchPage<RequestAudit>
}) {
  const { admin, tab, appId, consumerId } = route
  const navigate = useNavigate()
  const isAudit = tab === "events" || tab === "requests"
  const globalAudit = admin && isAudit
  const title =
    tab === "events" ? "事件日志" : tab === "requests" ? "请求日志" : "消费者"
  const loadAppChoices = useCallback(
    (signal: AbortSignal) => loadChoices(loadApps, signal),
    [loadApps]
  )
  const loadConsumerChoices = useCallback(
    (signal: AbortSignal) => loadChoices(loadConsumers, signal),
    [loadConsumers]
  )
  const apps = useData(loadAppChoices, revision)
  const appList = apps?.value
  const selectedApp = appList?.find((app) => app.app_id === appId)
  const consumers = useData(
    isAudit && selectedApp ? loadConsumerChoices : undefined,
    revision
  )
  const consumerList = consumers?.value
  const selectedConsumer = consumerList?.find(
    (consumer) => consumer.consumer_id === consumerId
  )

  if (!globalAudit && !appId && appList?.[0]) {
    return (
      <Navigate
        replace
        to={consolePath({ ...route, appId: appList[0].app_id })}
      />
    )
  }
  if (!admin && selectedApp && isAudit && !consumerId && consumerList?.[0]) {
    return (
      <Navigate
        replace
        to={consolePath({ ...route, consumerId: consumerList[0].consumer_id })}
      />
    )
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">{title}</h1>
        {admin && !isAudit && selectedApp && (
          <Button asChild>
            <Link to={consolePath({ ...route, createConsumer: true })}>
              <Plus /> 创建消费者
            </Link>
          </Button>
        )}
      </div>
      <div className="flex flex-wrap gap-4">
        <Field className="w-full gap-1.5 sm:w-64">
          <FieldLabel htmlFor="console-app-filter">飞书应用</FieldLabel>
          <Select
            value={globalAudit ? (appId ?? "all") : (selectedApp?.app_id ?? "")}
            disabled={!globalAudit && !appList?.length}
            onValueChange={(value) =>
              void navigate(
                consolePath({
                  ...route,
                  appId: value === "all" ? undefined : value,
                  consumerId: undefined,
                })
              )
            }
          >
            <SelectTrigger id="console-app-filter" className="w-full min-w-0">
              <SelectValue placeholder={apps ? "选择应用" : "加载应用…"} />
            </SelectTrigger>
            <SelectContent position="popper" align="start">
              {globalAudit && <SelectItem value="all">全部应用</SelectItem>}
              {globalAudit && appId && !selectedApp && (
                <SelectItem value={appId}>{appId}</SelectItem>
              )}
              {appList?.map((app) => (
                <SelectItem
                  value={app.app_id}
                  textValue={app.app_name ?? app.app_id}
                  key={app.app_id}
                >
                  <AppIdentity app={app} compact />
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        {isAudit && (
          <Field className="w-full gap-1.5 sm:w-64">
            <FieldLabel htmlFor="console-consumer-filter">消费者</FieldLabel>
            <Select
              value={
                globalAudit
                  ? (consumerId ?? "all")
                  : (selectedConsumer?.consumer_id ?? "")
              }
              disabled={globalAudit ? !appId : !consumerList?.length}
              onValueChange={(value) =>
                void navigate(
                  consolePath({
                    ...route,
                    consumerId: value === "all" ? undefined : value,
                  })
                )
              }
            >
              <SelectTrigger
                id="console-consumer-filter"
                className="w-full min-w-0"
              >
                <SelectValue placeholder="选择消费者" />
              </SelectTrigger>
              <SelectContent position="popper" align="start">
                {globalAudit && <SelectItem value="all">全部消费者</SelectItem>}
                {globalAudit && consumerId && !selectedConsumer && (
                  <SelectItem value={consumerId}>{consumerId}</SelectItem>
                )}
                {consumerList?.map((consumer) => (
                  <SelectItem
                    value={consumer.consumer_id}
                    key={consumer.consumer_id}
                  >
                    {consumer.consumer_name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Field>
        )}
      </div>
      {(apps?.error || consumers?.error) && (
        <ErrorAlert message={apps?.error ?? consumers?.error ?? ""} />
      )}
      {(!apps || (isAudit && selectedApp && !consumers)) && (
        <Skeleton className="h-24 w-full" />
      )}
      {!globalAudit && appList?.length === 0 && (
        <p className="text-sm text-muted-foreground">暂无可访问的飞书应用。</p>
      )}
      {!globalAudit && appId && appList && !selectedApp && (
        <ErrorAlert message="无法访问此应用，请选择其他应用。" />
      )}
      {selectedApp && !isAudit && (
        <ConsumerCollection
          route={route}
          load={loadConsumers}
          revision={revision}
        />
      )}
      {!admin && isAudit && selectedApp && consumerList?.length === 0 && (
        <p className="text-sm text-muted-foreground">
          此应用暂无可访问的消费者。
        </p>
      )}
      {!admin &&
        isAudit &&
        selectedApp &&
        consumerId &&
        consumerList &&
        !selectedConsumer && (
          <ErrorAlert message="无法访问此消费者，请选择其他消费者。" />
        )}
      {isAudit &&
        (globalAudit || (selectedApp && selectedConsumer)) &&
        (tab === "events" ? (
          <EventAudits load={loadEvents} route={route} revision={revision} />
        ) : (
          <RequestAudits
            load={loadRequests}
            route={route}
            revision={revision}
          />
        ))}
    </>
  )
}

function ConsumerCollection({
  route,
  load,
  revision,
}: {
  route: ConsoleRoute
  load: LoadPage<Consumer>
  revision: number
}) {
  return (
    <Collection<Consumer>
      load={load}
      revision={revision}
      rowKey={(consumer) => consumer.consumer_id}
      columns={[
        {
          title: "消费者",
          render: (consumer) => (
            <Button variant="link" className="px-0" asChild>
              <Link
                to={consolePath({ ...route, consumerId: consumer.consumer_id })}
              >
                {consumer.consumer_name}
              </Link>
            </Button>
          ),
        },
        {
          title: "状态",
          render: (consumer) => <Status value={consumer.status} />,
        },
        {
          title: "WebSocket 回包",
          render: (consumer) =>
            consumer.allow_websocket_response ? "允许" : "关闭",
        },
        {
          title: "消费者 UUID",
          render: (consumer) => <code>{consumer.consumer_id}</code>,
        },
      ]}
    />
  )
}

const userSections = [
  { id: "apps", label: "飞书应用", icon: Layers },
  { id: "consumers", label: "消费者", icon: Server },
  { id: "events", label: "事件日志", icon: ScrollText },
  { id: "requests", label: "请求日志", icon: ClipboardList },
] as const

const adminSections = [
  ...userSections,
  { id: "users", label: "用户", icon: Users },
] as const

function ConsoleSidebar({
  route,
  profile,
  onAdminModeChange,
  onLogout,
}: {
  route: ConsoleRoute
  profile: User
  onAdminModeChange: (admin: boolean) => void
  onLogout: () => void
}) {
  const { admin, tab, appId, consumerId } = route
  const { setOpenMobile } = useSidebar()
  const { resolvedTheme, setTheme } = useTheme()
  const dark = resolvedTheme === "dark"
  const keepAuditFilters = !admin || tab === "events" || tab === "requests"
  return (
    <Sidebar>
      <SidebarHeader>
        <div className="flex h-9 items-center gap-2 px-2 text-sm font-semibold">
          <Cable className="size-5" /> lark-gateway
        </div>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupContent>
            <nav aria-label={admin ? "全局管理" : "普通用户"}>
              <SidebarMenu>
                {(admin ? adminSections : userSections).map(
                  ({ id, label, icon: Icon }) => {
                    const active = tab === id
                    const auditLink =
                      keepAuditFilters && (id === "events" || id === "requests")
                    return (
                      <SidebarMenuItem key={id}>
                        <SidebarMenuButton asChild isActive={active}>
                          <Link
                            to={consolePath({
                              admin,
                              tab: id,
                              appId:
                                id === "consumers" || auditLink
                                  ? appId
                                  : undefined,
                              consumerId: auditLink ? consumerId : undefined,
                            })}
                            aria-current={active ? "page" : undefined}
                            onClick={() => setOpenMobile(false)}
                          >
                            <Icon /> <span>{label}</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    )
                  }
                )}
              </SidebarMenu>
            </nav>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <SidebarMenuButton
                  size="lg"
                  className="h-auto min-h-12"
                  aria-label="账号菜单"
                >
                  <Avatar className="size-9">
                    <AvatarImage
                      src={profile.picture}
                      referrerPolicy="no-referrer"
                    />
                    <AvatarFallback>
                      {(profile.nickname ?? profile.email ?? "U").slice(0, 1)}
                    </AvatarFallback>
                  </Avatar>
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">
                    {profile.nickname ?? "未设置昵称"}
                  </span>
                </SidebarMenuButton>
              </DropdownMenuTrigger>
              <DropdownMenuContent
                align="start"
                side="top"
                className="w-(--radix-dropdown-menu-trigger-width)"
              >
                <DropdownMenuLabel className="break-all text-muted-foreground">
                  {profile.email ?? "未提供邮箱"}
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                {profile.is_global_admin && (
                  <DropdownMenuItem onSelect={() => onAdminModeChange(!admin)}>
                    {admin ? <UserRound /> : <Shield />}
                    {admin ? "退出管理员模式" : "进入管理员模式"}
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem
                  onSelect={() => setTheme(dark ? "light" : "dark")}
                >
                  {dark ? <Sun /> : <Moon />}
                  {dark ? "浅色模式" : "深色模式"}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={onLogout}>
                  <LogOut /> 退出登录
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  )
}

export default function Console({
  api,
  profile,
  route,
  onAdminModeChange,
  onLogout,
}: {
  api: API
  profile: User
  route: ConsoleRoute
  onAdminModeChange: (admin: boolean) => void
  onLogout: () => void
}) {
  const { admin, tab, appId, consumerId, auditDetail, createConsumer } = route
  const navigate = useNavigate()
  const resourceSection =
    !auditDetail &&
    (tab === "events" ||
      tab === "requests" ||
      (tab === "consumers" && !consumerId && !createConsumer))
  const consumerDetailPage = tab === "consumers" && !!consumerId
  const appPath = consolePath({ admin, tab: "consumers", appId })
  const [revision, setRevision] = useState(0)
  const [editor, setEditor] = useState<Editor>()
  const refresh = () => setRevision((value) => value + 1)
  const loadApp = useCallback(
    (signal: AbortSignal) =>
      api(admin ? "adminGetApp" : "getApp", {
        path: { appId: appId! },
        signal,
      }),
    [api, admin, appId]
  )
  const loadConsumer = useCallback(
    (signal: AbortSignal) =>
      api(admin ? "adminGetConsumer" : "getConsumer", {
        path: { appId: appId!, consumerId: consumerId! },
        signal,
      }),
    [api, admin, appId, consumerId]
  )
  const loadSocket = useCallback(
    (signal: AbortSignal) =>
      api(admin ? "adminGetConsumerWebSocket" : "getConsumerWebSocket", {
        path: { appId: appId!, consumerId: consumerId! },
        signal,
      }),
    [api, admin, appId, consumerId]
  )
  const appDetail = useData(createConsumer ? loadApp : undefined, revision)
  const consumerDetail = useData(
    consumerDetailPage ? loadConsumer : undefined,
    revision
  )
  const currentApp = appDetail?.value
  const currentConsumer = consumerDetail?.value
  const socket = useData(consumerDetailPage ? loadSocket : undefined, revision)

  const loadApps = useCallback<LoadPage<App>>(
    (query, signal) =>
      api(admin ? "adminListApps" : "listApps", { query, signal }),
    [api, admin]
  )
  const loadConsumers = useCallback<LoadPage<Consumer>>(
    (query, signal) =>
      api(admin ? "adminListConsumers" : "listConsumers", {
        path: { appId: appId! },
        query,
        signal,
      }),
    [api, admin, appId]
  )
  const loadMembers = useCallback<LoadPage<Member>>(
    (query, signal) =>
      api(admin ? "adminListConsumerMembers" : "listConsumerMembers", {
        path: { appId: appId!, consumerId: consumerId! },
        query,
        signal,
      }),
    [api, admin, appId, consumerId]
  )
  const loadUsers = useCallback<SearchPage<User>>(
    (query, filters, signal) =>
      api("adminListUsers", {
        query: { ...query, query: filters.query },
        signal,
      }),
    [api]
  )
  const loadEvents = useCallback<SearchPage<EventAuditSummary>>(
    (query, filters, signal) => {
      const { stage, event_type, event_id, delivery_id, from, to } = filters
      if (stage !== undefined && !isEventAuditStage(stage)) {
        return Promise.reject(new Error("无效的事件处理环节"))
      }
      const params: operations["listEventAudit"]["parameters"]["query"] = {
        ...query,
        stage,
        event_type,
        event_id,
        delivery_id,
        from,
        to,
      }
      return admin
        ? api("adminListEventAudit", {
            query: { ...params, app_id: appId, consumer_id: consumerId },
            signal,
          })
        : api("listEventAudit", {
            path: { appId: appId!, consumerId: consumerId! },
            query: params,
            signal,
          })
    },
    [api, admin, appId, consumerId]
  )
  const loadRequests = useCallback<SearchPage<RequestAudit>>(
    (query, filters, signal) => {
      const { request_id, method, path_template, from, to } = filters
      const params: operations["listOpenApiAudit"]["parameters"]["query"] = {
        ...query,
        request_id,
        method,
        path_template,
        from,
        to,
      }
      return admin
        ? api("adminListOpenApiAudit", {
            query: { ...params, app_id: appId, consumer_id: consumerId },
            signal,
          })
        : api("listOpenApiAudit", {
            path: { appId: appId!, consumerId: consumerId! },
            query: params,
            signal,
          })
    },
    [api, admin, appId, consumerId]
  )
  const [membership, setMembership] = useState<{
    path: string
    revision: number
    role?: Member["role"]
  }>()
  useEffect(() => {
    if (!consumerId || admin || !consumerDetailPage) return
    const controller = new AbortController()
    const id = consumerId
    async function ownRole() {
      for (let page = 1; !controller.signal.aborted; page++) {
        const result = await loadMembers(
          { page, page_size: 100 },
          controller.signal
        )
        const own = result.data.find(
          (member) => member.user_id === profile.user_id
        )
        if (own || page * result.page_size >= result.total) {
          if (!controller.signal.aborted)
            setMembership({ path: id, revision, role: own?.role })
          return
        }
      }
    }
    void ownRole().catch(() => {
      /* The members table reports request errors. */
    })
    return () => controller.abort()
  }, [
    admin,
    consumerId,
    loadMembers,
    profile.user_id,
    revision,
    consumerDetailPage,
  ])
  const canManageMembers =
    admin ||
    (membership?.path === consumerId &&
      membership?.revision === revision &&
      membership.role === "maintainer")
  const confirm = (title: string, description: string, run: Editor["run"]) =>
    setEditor({ title, description, button: "确认", destructive: true, run })

  function appEditor(edit?: App) {
    setEditor({
      title: edit ? "修改飞书应用" : "注册飞书应用",
      fields: (
        <>
          {!edit && <TextField name="app_id" label="飞书 App ID" required />}
          <TextField
            name="secret"
            label={edit ? "上游 App Secret（可选）" : "上游 App Secret"}
            type="password"
            required={!edit}
          />
          {statusField(edit?.status)}
        </>
      ),
      run: async (data) => {
        const status = selectedStatus(data)
        const secret = String(data.get("secret") ?? "")
        if (edit) {
          await api("updateApp", {
            path: { appId: edit.app_id },
            body: {
              status,
              ...(secret ? { upstream_app_secret: secret } : {}),
            },
          })
        } else {
          await api("registerApp", {
            body: {
              app_id: String(data.get("app_id")),
              upstream_app_secret: secret,
              status,
            },
          })
        }
        return undefined
      },
    })
  }

  function consumerEditor(consumer: Consumer) {
    setEditor({
      title: "修改消费者",
      wide: true,
      fields: (
        <>
          <ConsumerBasics consumer={consumer} />
          <ConsumerPermissions
            api={api}
            appId={consumer.app_id}
            consumer={consumer}
          />
          <ConsumerChatAccess
            api={api}
            appId={consumer.app_id}
            consumer={consumer}
          />
        </>
      ),
      run: async (data) => {
        await api("adminUpdateConsumer", {
          path: { appId: consumer.app_id, consumerId: consumer.consumer_id },
          body: consumerPolicy(data, consumer),
        })
        return undefined
      },
    })
  }

  function memberEditor(edit?: Member) {
    setEditor({
      title: edit ? "修改成员角色" : "添加成员",
      fields: (
        <>
          {!edit && <TextField name="user_id" label="用户 UUID" required />}
          {roleField(edit?.role)}
        </>
      ),
      run: async (data) => {
        const role =
          data.get("role") === "maintainer" ? "maintainer" : "developer"
        const path = { appId: appId!, consumerId: consumerId! }
        if (edit) {
          await api(
            admin ? "adminUpdateConsumerMember" : "updateConsumerMember",
            {
              path: { ...path, userId: edit.user_id },
              body: { role },
            }
          )
        } else {
          await api(admin ? "adminAddConsumerMember" : "addConsumerMember", {
            path,
            body: { user_id: String(data.get("user_id")), role },
          })
        }
        return undefined
      },
    })
  }

  const actions = (right: ReactNode) => (
    <div className="flex flex-wrap items-center gap-2">{right}</div>
  )
  return (
    <>
      <ConsoleSidebar
        route={route}
        profile={profile}
        onAdminModeChange={onAdminModeChange}
        onLogout={onLogout}
      />
      <SidebarInset className="min-w-0">
        <header className="flex h-14 items-center gap-3 border-b px-4 sm:px-6">
          <SidebarTrigger aria-label="切换侧边栏" />
          <span className="text-sm font-medium">
            {admin ? "全局管理" : "普通用户"}
          </span>
          {!createConsumer && (
            <Button
              className="ml-auto"
              variant="outline"
              size="sm"
              onClick={refresh}
            >
              <RefreshCw /> 刷新
            </Button>
          )}
        </header>
        <div className="mx-auto w-full max-w-7xl space-y-5 p-4 sm:p-6">
          {(consumerId ? consumerDetail : appDetail)?.error && (
            <ErrorAlert
              message={(consumerId ? consumerDetail : appDetail)?.error ?? ""}
            />
          )}
          {(createConsumer || consumerDetailPage) &&
            !(consumerId ? consumerDetail : appDetail) && (
              <Skeleton className="h-12 w-full" />
            )}
          {resourceSection && (
            <ResourceSection
              route={route}
              revision={revision}
              loadApps={loadApps}
              loadConsumers={loadConsumers}
              loadEvents={loadEvents}
              loadRequests={loadRequests}
            />
          )}
          {auditDetail && (
            <AuditDetails api={api} route={route} revision={revision} />
          )}
          {tab === "apps" && !appId && (
            <>
              <div className="flex items-center justify-between">
                <h1 className="text-xl font-semibold">飞书应用</h1>
                {admin && (
                  <Button onClick={() => appEditor()}>
                    <Plus /> 注册应用
                  </Button>
                )}
              </div>
              <Collection<App>
                load={loadApps}
                revision={revision}
                rowKey={(a) => a.app_id}
                columns={[
                  {
                    title: "应用",
                    render: (a) => (
                      <Button variant="link" className="px-0" asChild>
                        <Link
                          to={consolePath({
                            admin,
                            tab: "consumers",
                            appId: a.app_id,
                          })}
                        >
                          <AppIdentity app={a} />
                        </Link>
                      </Button>
                    ),
                  },
                  { title: "App ID", render: (a) => <code>{a.app_id}</code> },
                  {
                    title: "状态",
                    render: (a) => <Status value={a.status} />,
                  },
                  {
                    title: "上游连接",
                    render: (a) => <Status value={a.upstream_state} />,
                  },
                  ...(admin
                    ? [
                        {
                          title: "操作",
                          render: (app: App) =>
                            actions(
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => appEditor(app)}
                                >
                                  修改应用
                                </Button>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    confirm(
                                      "软删除应用",
                                      "应用下的消费者需要先软删除。",
                                      async () => {
                                        await api("deleteApp", {
                                          path: { appId: app.app_id },
                                        })
                                        return undefined
                                      }
                                    )
                                  }
                                >
                                  删除应用
                                </Button>
                              </>
                            ),
                        },
                      ]
                    : []),
                ]}
              />
            </>
          )}

          {createConsumer && (
            <>
              <Button variant="ghost" size="sm" asChild>
                <Link to={appPath}>
                  <ArrowLeft /> 消费者
                </Link>
              </Button>
              {currentApp?.status === "deleted" ? (
                <ErrorAlert message="该应用已删除，无法创建消费者。" />
              ) : (
                currentApp && (
                  <CreateConsumerPage
                    api={api}
                    app={currentApp}
                    appPath={appPath}
                    loadUsers={loadUsers}
                  />
                )
              )}
            </>
          )}
          {appId && consumerId && currentConsumer && (
            <>
              <Button variant="ghost" size="sm" asChild>
                <Link to={appPath}>
                  <ArrowLeft /> 消费者
                </Link>
              </Button>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h1 className="text-xl font-semibold">
                    {currentConsumer.consumer_name}
                  </h1>
                  <p className="text-sm text-muted-foreground">
                    {currentConsumer.consumer_id}
                  </p>
                </div>
                {actions(
                  <>
                    <Status value={currentConsumer.status} />
                    {admin && (
                      <Button
                        variant="outline"
                        onClick={() => consumerEditor(currentConsumer)}
                      >
                        修改配置
                      </Button>
                    )}
                    <Button
                      variant="outline"
                      onClick={() =>
                        confirm(
                          "轮换 App Secret",
                          "新凭据签发后，旧凭据及连接立即失效。",
                          async () =>
                            api(
                              admin
                                ? "adminRotateConsumerSecret"
                                : "rotateConsumerSecret",
                              {
                                path: {
                                  appId: appId!,
                                  consumerId,
                                },
                              }
                            )
                        )
                      }
                    >
                      轮换 Secret
                    </Button>
                    {admin && (
                      <Button
                        variant="destructive"
                        onClick={() =>
                          confirm(
                            "软删除消费者",
                            "删除会撤销该消费者的凭据并关闭连接。",
                            async () => {
                              await api("adminDeleteConsumer", {
                                path: {
                                  appId: appId!,
                                  consumerId,
                                },
                              })
                              void navigate(appPath, { replace: true })
                              return undefined
                            }
                          )
                        }
                      >
                        删除消费者
                      </Button>
                    )}
                  </>
                )}
              </div>
              {socket?.error && <ErrorAlert message={socket.error} />}
              {socket?.value && <SocketCard socket={socket.value} />}
              <Card>
                <CardHeader>
                  <CardTitle>订阅和权限</CardTitle>
                </CardHeader>
                <CardContent className="grid gap-4 text-sm sm:grid-cols-3">
                  <div>
                    <div className="text-muted-foreground">事件类型</div>
                    <div className="wrap-anywhere">
                      {currentConsumer.event_types.join("、") || "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">飞书 scopes</div>
                    <div className="break-all">
                      {currentConsumer.scopes.join("、") || "—"}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">WebSocket 回包</div>
                    <div>
                      {currentConsumer.allow_websocket_response
                        ? "允许"
                        : "关闭"}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">Mock 写操作</div>
                    <div>{currentConsumer.mock_writes ? "开启" : "关闭"}</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">群聊访问范围</div>
                    <div className="wrap-anywhere">
                      {currentConsumer.allowed_chat_ids == null
                        ? "按飞书 scopes 授权"
                        : currentConsumer.allowed_chat_ids.join("、") ||
                          "允许访问零个群"}
                    </div>
                  </div>
                  <div>
                    <div className="text-muted-foreground">
                      入群自动授权规则
                    </div>
                    <div className="wrap-anywhere">
                      {currentConsumer.allowed_chat_rules
                        ?.map(
                          (rule) =>
                            rule.name + (rule.enabled ? "" : "（已停用）")
                        )
                        .join("、") || "—"}
                    </div>
                  </div>
                </CardContent>
              </Card>
              <div className="flex items-center justify-between">
                <h2 className="font-semibold">成员</h2>
                {canManageMembers && (
                  <Button size="sm" onClick={() => memberEditor()}>
                    <Plus /> 添加成员
                  </Button>
                )}
              </div>
              <Collection<Member>
                key={consumerId}
                load={loadMembers}
                revision={revision}
                rowKey={(member) => member.user_id}
                columns={[
                  {
                    title: "成员",
                    render: (member) => <Person person={member} />,
                  },
                  {
                    title: "角色",
                    render: (member) => <Status value={member.role} />,
                  },
                  {
                    title: "用户 UUID",
                    render: (member) => <code>{member.user_id}</code>,
                  },
                  ...(canManageMembers
                    ? [
                        {
                          title: "操作",
                          render: (member: Member) =>
                            actions(
                              <>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() => memberEditor(member)}
                                >
                                  修改角色
                                </Button>
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  onClick={() =>
                                    confirm(
                                      "移除成员",
                                      "移除后立即撤销该成员的权限。",
                                      async () => {
                                        await api(
                                          admin
                                            ? "adminDeleteConsumerMember"
                                            : "deleteConsumerMember",
                                          {
                                            path: {
                                              appId: appId!,
                                              consumerId,
                                              userId: member.user_id,
                                            },
                                          }
                                        )
                                        return undefined
                                      }
                                    )
                                  }
                                >
                                  移除
                                </Button>
                              </>
                            ),
                        },
                      ]
                    : []),
                ]}
              />
            </>
          )}

          {tab === "users" && admin && (
            <SearchTable<User>
              load={loadUsers}
              revision={revision}
              fields={[["query", "昵称、邮箱或用户 UUID"]]}
              rowKey={(row) => row.user_id}
              columns={[
                { title: "用户", render: (row) => <Person person={row} /> },
                {
                  title: "用户 UUID",
                  render: (row) => <code>{row.user_id}</code>,
                },
                {
                  title: "权限",
                  render: (row) =>
                    row.is_global_admin ? (
                      <Badge>全局管理员</Badge>
                    ) : (
                      "普通用户"
                    ),
                },
              ]}
            />
          )}
          {editor && (
            <EditDialog
              editor={editor}
              onClose={() => setEditor(undefined)}
              updated={refresh}
            />
          )}
        </div>
      </SidebarInset>
    </>
  )
}
