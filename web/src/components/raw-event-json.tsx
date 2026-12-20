import { useMemo } from "react"
import { format as formatJSON } from "jsonc-parser"
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockLine,
  CodeBlockTitle,
} from "@/components/ui/code-block"
import { useHighlightedCode } from "@/hooks/use-highlighted-code"

function formatEventJSON(raw: string) {
  const edits = formatJSON(raw, undefined, { tabSize: 2, insertSpaces: true })
  edits.sort((a, b) => a.offset - b.offset || a.length - b.length)

  // Apply whitespace edits in one pass. Rebuilding the string for each edit
  // is expensive for large events, and parsing into JS values can round IDs.
  const parts: string[] = []
  let position = 0
  for (const { offset, length, content } of edits) {
    parts.push(raw.slice(position, offset), content)
    position = offset + length
  }
  parts.push(raw.slice(position))
  return parts.join("")
}

function HighlightedJSON({ value }: { value: string }) {
  const lines = useHighlightedCode(value, "json")
  return lines.map((line, index) => (
    <CodeBlockLine key={index}>{line}</CodeBlockLine>
  ))
}

export default function RawEventJSON({ raw }: { raw: string }) {
  const value = useMemo(() => formatEventJSON(raw), [raw])
  // Keep larger events in a single text node to bound highlighting work.
  const highlight = value.length <= 64 * 1024

  return (
    <CodeBlock className="mt-4" size="sm">
      <CodeBlockHeader>
        <CodeBlockTitle>飞书原始事件</CodeBlockTitle>
        <CodeBlockActions>
          <CodeBlockCopyButton
            value={raw}
            aria-label="复制原文"
            title="复制原文"
          />
        </CodeBlockActions>
      </CodeBlockHeader>
      <CodeBlockContent
        aria-label="飞书原始事件"
        className="max-h-96"
        lineNumbers={highlight}
        wrap
      >
        {highlight ? <HighlightedJSON value={value} /> : value}
      </CodeBlockContent>
    </CodeBlock>
  )
}
