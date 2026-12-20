import { useId, useState } from "react"
import { format } from "date-fns"
import { CalendarDays } from "lucide-react"
import { zhCN } from "react-day-picker/locale"
import { Button } from "@/components/ui/button"
import { Calendar } from "@/components/ui/calendar"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"

export function DateTimeFilter({
  name,
  label,
}: {
  name: string
  label: string
}) {
  const id = useId()
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState<Date>()
  const [day, setDay] = useState<Date>()
  const [time, setTime] = useState("00:00")

  function apply() {
    if (!day || !time) return
    const next = new Date(format(day, "yyyy-MM-dd") + "T" + time)
    if (Number.isNaN(next.getTime())) return
    setValue(next)
    setOpen(false)
  }

  return (
    <Field className="w-full gap-1.5 sm:w-52">
      <FieldLabel htmlFor={`${id}-trigger`}>{label}</FieldLabel>
      <input type="hidden" name={name} value={value?.toISOString() ?? ""} />
      <Popover
        open={open}
        onOpenChange={(next) => {
          if (next) {
            setDay(value)
            setTime(value ? format(value, "HH:mm") : "00:00")
          }
          setOpen(next)
        }}
      >
        <PopoverTrigger asChild>
          <Button
            id={`${id}-trigger`}
            type="button"
            variant="outline"
            className="justify-start"
          >
            <CalendarDays />{" "}
            {value ? format(value, "yyyy-MM-dd HH:mm") : "选择日期和时间"}
          </Button>
        </PopoverTrigger>
        <PopoverContent align="start" aria-label={label} className="w-auto">
          <Calendar
            mode="single"
            selected={day}
            required
            onSelect={setDay}
            defaultMonth={day}
            locale={zhCN}
            autoFocus
          />
          <Field orientation="horizontal" className="px-2">
            <FieldLabel htmlFor={`${id}-time`} className="shrink-0 grow-0">
              时间
            </FieldLabel>
            <Input
              id={`${id}-time`}
              type="time"
              className="min-w-32"
              aria-label={`${label}时间`}
              value={time}
              onChange={(event) => setTime(event.target.value)}
            />
          </Field>
          <div className="flex justify-between gap-2 px-2 pb-2">
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setValue(undefined)
                setOpen(false)
              }}
            >
              清除
            </Button>
            <Button type="button" disabled={!day || !time} onClick={apply}>
              确定
            </Button>
          </div>
        </PopoverContent>
      </Popover>
    </Field>
  )
}
