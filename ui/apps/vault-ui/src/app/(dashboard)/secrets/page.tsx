'use client'

import { useState, useEffect, useCallback, useMemo, useRef, memo } from 'react'
import { useSWRConfig } from 'swr'
import { useVaultSWR, useVaultMutate } from '@/hooks/useVaultSWR'
import { useAsyncAction } from '@/hooks/useAsyncAction'
import { api } from '@/lib/api'
import { decodeSecretBlob, encodeSecretBlob, safeJsonParse } from '@/lib/safe'
import { buildSecretTree, ancestorsOf, type TreeNode } from '@/lib/secret-tree'
import { PageHeader } from '@/components/ui/PageHeader'
import { Card, CardHeader, CardTitle, CardBody } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { EmptyState } from '@/components/ui/EmptyState'
import { ConfirmModal } from '@/components/ui/ConfirmModal'
import { ErrorBanner, LoadError } from '@/components/ErrorBanner'
import {
  Lock, ChevronRight, ChevronDown, Eye, EyeOff, Plus, Trash2, Save, Code2,
  Folder, FolderOpen, Search,
} from 'lucide-react'
import { cn } from '@/lib/utils'

interface SecretListResponse {
  paths?: string[]
  secrets?: Array<{ path: string; environment?: string; tags?: string[] }>
}

/** Wire shape of `GET /v1/secret/data/*path`. */
interface SecretReadResponse {
  data: string // base64(JSON)
  version: number
  created_at: string
  metadata: Record<string, string>
}

/** Wire shape of `POST /v1/secret/delete/*path`. */
interface DeleteResponse {
  count: number
}

/** An editable key/value row. `id` is stable across reorders — see FieldRow. */
interface Field {
  id: string
  k: string
  v: string
}

// The API's `data` field is a single base64 string, not a JSON object.
// `decodeSecretBlob` / `encodeSecretBlob` (lib/safe) own that conversion and
// return a Result rather than throwing: a corrupt or non-base64 value must
// render an error in the panel, not unmount the page.

/** Monotonic ids for field rows; only needs to be unique within a session. */
let fieldSeq = 0
const nextFieldId = () => `f${++fieldSeq}`
const toFields = (obj: Record<string, string>): Field[] =>
  Object.entries(obj).map(([k, v]) => ({ id: nextFieldId(), k, v }))

// ---------------------------------------------------------------------------
// Tree

interface TreeRowProps {
  node: TreeNode
  depth: number
  selected: string | null
  expanded: ReadonlySet<string>
  onSelect: (path: string) => void
  onToggle: (path: string) => void
}

/**
 * One tree row plus its children.
 *
 * `memo` matters here: the tree re-renders on every keystroke in the editor
 * otherwise, and a vault with a few hundred paths makes that visible. The
 * callbacks it closes over are all `useCallback`-stable, so the comparison
 * actually holds.
 */
const TreeRow = memo(function TreeRow({
  node,
  depth,
  selected,
  expanded,
  onSelect,
  onToggle,
}: TreeRowProps) {
  const isFolder = node.children.length > 0
  const isOpen = expanded.has(node.path)
  const isSelected = selected === node.path

  // A node can be both a folder and a secret. Clicking selects the secret when
  // there is one; the chevron is the only way to toggle in that case.
  const handleClick = useCallback(() => {
    if (node.isLeaf) onSelect(node.path)
    else if (isFolder) onToggle(node.path)
  }, [node.isLeaf, node.path, isFolder, onSelect, onToggle])

  const handleToggle = useCallback(
    (e: React.MouseEvent) => {
      e.stopPropagation()
      onToggle(node.path)
    },
    [node.path, onToggle],
  )

  return (
    <li>
      <div
        className={cn(
          'group relative flex items-center gap-1 rounded-lg transition-colors',
          // Brass, matching the sidebar's active item and the primary action.
          // Selection was previously a blue wash, the one place in the app that
          // said "current" in a colour nothing else used.
          isSelected ? 'bg-brass/[0.12]' : 'hover:bg-surface-2',
        )}
        style={{ paddingLeft: `${depth * 12}px` }}
      >
        {isSelected && (
          <span
            className="absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-4 rounded-full bg-brass"
            aria-hidden="true"
          />
        )}
        {isFolder ? (
          <button
            onClick={handleToggle}
            aria-label={isOpen ? `Collapse ${node.name}` : `Expand ${node.name}`}
            aria-expanded={isOpen}
            className="p-1 text-ink-faint hover:text-ink transition-colors focus-ring rounded shrink-0"
          >
            {isOpen ? (
              <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
        ) : (
          <span className="w-[22px] shrink-0" aria-hidden="true" />
        )}

        <button
          onClick={handleClick}
          aria-current={isSelected ? 'true' : undefined}
          className={cn(
            'flex-1 min-w-0 flex items-center gap-1.5 px-1 py-1.5 text-sm text-left rounded-lg focus-ring',
            isSelected ? 'text-ink font-medium' : 'text-ink',
          )}
        >
          {isFolder ? (
            isOpen ? (
              <FolderOpen className="w-4 h-4 shrink-0 text-ink-faint" aria-hidden="true" />
            ) : (
              <Folder className="w-4 h-4 shrink-0 text-ink-faint" aria-hidden="true" />
            )
          ) : (
            <Lock className="w-4 h-4 shrink-0 text-ink-faint" aria-hidden="true" />
          )}
          <span className="truncate font-mono text-sm">{node.name}</span>
          {isFolder && node.isLeaf && (
            <span className="text-xs text-ink-faint shrink-0" title="Also a secret">
              ●
            </span>
          )}
          {/* How much is under a folder, so a collapsed branch still says
              whether it holds two secrets or two hundred. */}
          {isFolder && (
            <span className="ml-auto pl-1.5 shrink-0 text-xs tabular-nums text-ink-faint">
              {node.leafCount}
            </span>
          )}
        </button>
      </div>

      {isFolder && isOpen && (
        <ul className="space-y-0.5" role="group">
          {node.children.map(child => (
            <TreeRow
              key={child.path}
              node={child}
              depth={depth + 1}
              selected={selected}
              expanded={expanded}
              onSelect={onSelect}
              onToggle={onToggle}
            />
          ))}
        </ul>
      )}
    </li>
  )
})

// ---------------------------------------------------------------------------
// Field row

interface FieldRowProps {
  field: Field
  index: number
  masked: boolean
  onChange: (id: string, patch: Partial<Field>) => void
  onRemove: (id: string) => void
  onToggleMask: (id: string) => void
}

/**
 * Keyed by `field.id`, never by array index.
 *
 * Index keys are the classic React list bug: delete row 0 of three and React
 * reconciles the *remaining* rows onto the old keys, so row 1's value appears
 * in row 0 and the mask state (also index-keyed before) follows the slot rather
 * than the field. For a form full of secrets, showing the wrong value under the
 * wrong key is not a cosmetic issue.
 */
const FieldRow = memo(function FieldRow({
  field,
  index,
  masked,
  onChange,
  onRemove,
  onToggleMask,
}: FieldRowProps) {
  return (
    // A row in a table rather than three bordered boxes floating in a stack.
    // The cell borders were doing nothing that the row divider does not, and a
    // secret with a dozen fields turned into a wall of outlines.
    <div className="group/row flex items-stretch">
      <input
        value={field.k}
        onChange={e => onChange(field.id, { k: e.target.value })}
        placeholder="key"
        aria-label={`Field ${index + 1} key`}
        className="w-1/3 min-w-0 px-3 py-2 text-sm font-mono bg-transparent text-ink placeholder:text-ink-faint border-r border-line focus:outline-none focus:ring-2 focus:ring-inset focus:ring-primary-500/40 focus:bg-surface-2"
      />
      <div className="relative flex-1 min-w-0 flex">
        <input
          type={masked ? 'password' : 'text'}
          value={field.v}
          onChange={e => onChange(field.id, { v: e.target.value })}
          placeholder="value"
          aria-label={`Field ${index + 1} value`}
          autoComplete="off"
          spellCheck={false}
          className="w-full px-3 py-2 pr-8 text-sm font-mono bg-transparent text-ink placeholder:text-ink-faint focus:outline-none focus:ring-2 focus:ring-inset focus:ring-primary-500/40 focus:bg-surface-2"
        />
        <button
          type="button"
          onClick={() => onToggleMask(field.id)}
          aria-label={masked ? `Show value for ${field.k || `field ${index + 1}`}` : `Hide value for ${field.k || `field ${index + 1}`}`}
          className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-faint hover:text-ink transition-colors focus-ring rounded"
        >
          {masked ? <Eye className="w-3.5 h-3.5" aria-hidden="true" /> : <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />}
        </button>
      </div>
      {/* Revealed on hover or keyboard focus. Delete sitting permanently beside
          every row invites the mis-click; hiding it from the keyboard would be
          worse, hence focus-within as well as hover. */}
      <button
        onClick={() => onRemove(field.id)}
        aria-label={`Remove field ${field.k || index + 1}`}
        className="px-2.5 text-ink-faint opacity-0 group-hover/row:opacity-100 focus:opacity-100 hover:text-danger-600 transition-all focus-ring rounded"
      >
        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
      </button>
    </div>
  )
})

/** Shared editor for a list of key/value fields. */
function FieldEditor({
  fields,
  setFields,
}: {
  fields: Field[]
  setFields: React.Dispatch<React.SetStateAction<Field[]>>
}) {
  // Masked-by-default; tracked by field id so it survives reordering.
  const [revealed, setRevealed] = useState<ReadonlySet<string>>(new Set())

  const onChange = useCallback(
    (id: string, patch: Partial<Field>) => {
      setFields(prev => prev.map(f => (f.id === id ? { ...f, ...patch } : f)))
    },
    [setFields],
  )

  const onRemove = useCallback(
    (id: string) => {
      setFields(prev => prev.filter(f => f.id !== id))
      setRevealed(prev => {
        if (!prev.has(id)) return prev
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    },
    [setFields],
  )

  const onToggleMask = useCallback((id: string) => {
    setRevealed(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const onAdd = useCallback(() => {
    setFields(prev => [...prev, { id: nextFieldId(), k: '', v: '' }])
  }, [setFields])

  return (
    <div>
      <div className="rounded-xl border border-line overflow-hidden">
        <div className="flex bg-surface-2 border-b border-line text-xs font-semibold uppercase tracking-[0.1em] text-ink-muted">
          <span className="w-1/3 px-3 py-2 border-r border-line">Key</span>
          <span className="flex-1 px-3 py-2">Value</span>
          <span className="w-[34px]" aria-hidden="true" />
        </div>
        <div className="divide-y divide-line">
          {fields.length === 0 && (
            <p className="px-3 py-4 text-sm text-ink-faint">
              No fields yet — add one below.
            </p>
          )}
          {fields.map((field, idx) => (
            <FieldRow
              key={field.id}
              field={field}
              index={idx}
              masked={!revealed.has(field.id)}
              onChange={onChange}
              onRemove={onRemove}
              onToggleMask={onToggleMask}
            />
          ))}
        </div>
      </div>
      <Button variant="ghost" size="sm" onClick={onAdd} className="mt-2">
        <Plus className="w-3.5 h-3.5" aria-hidden="true" /> Add field
      </Button>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Rotation schedule

/** Wire shape of `/v1/secret/rotation-schedule/*path`; GET, PUT and DELETE all answer it. */
interface RotationSchedule {
  path: string
  secret_type: string
  interval_seconds: number | null
  webhook_url: string | null
  next_rotation_at: string | null
  last_rotated_at: string | null
}

const UNIT_SECONDS = { hours: 3600, days: 86_400 } as const
type IntervalUnit = keyof typeof UNIT_SECONDS

/** The interval the server accepts: 1 hour to 10 years. */
const MIN_INTERVAL_SECONDS = 3600
const MAX_INTERVAL_SECONDS = 10 * 365 * 86_400

/** Why the server would refuse this schedule, or '' if it would not (as far as a browser can tell). */
function scheduleProblem(seconds: number, webhook: string): string {
  if (
    !Number.isInteger(seconds) ||
    seconds < MIN_INTERVAL_SECONDS ||
    seconds > MAX_INTERVAL_SECONDS
  ) {
    return 'The interval must be a whole number of hours or days, from 1 hour to 10 years.'
  }
  let url: URL
  try {
    url = new URL(webhook)
  } catch {
    return 'The webhook must be a URL.'
  }
  if (url.protocol !== 'https:') return 'The webhook must use https.'
  if (url.username || url.password) return 'The webhook must not carry a user name or password.'
  // '' for https's own port, 443, written out or not.
  if (url.port) return 'The webhook must use port 443: the vault sends reminders to no other.'
  return ''
}

/** The interval in its largest whole unit, e.g. "90 days". */
function formatInterval(seconds: number): string {
  const [n, unit] =
    seconds % 86_400 === 0
      ? [seconds / 86_400, 'day']
      : seconds % 3600 === 0
        ? [seconds / 3600, 'hour']
        : [seconds, 'second']
  return `${n} ${unit}${n === 1 ? '' : 's'}`
}

function RotationSchedulePanel({ path }: { path: string }) {
  const vaultMutate = useVaultMutate()
  // SecretEditor renders this only once the path has encoded, so this cannot throw.
  const url = api.secret.rotationSchedule(path)
  const { data, error, isLoading, mutate: revalidate } = useVaultSWR<RotationSchedule>(url)

  const [editing, setEditing] = useState(false)
  const [amount, setAmount] = useState('90')
  const [unit, setUnit] = useState<IntervalUnit>('days')
  // The stored interval, kept exactly until the amount or unit is changed:
  // one set through the API need not be a whole number of hours.
  const [keptSeconds, setKeptSeconds] = useState<number | null>(null)
  const [webhook, setWebhook] = useState('')
  const [clearOpen, setClearOpen] = useState(false)
  const save = useAsyncAction()
  const clear = useAsyncAction()

  const startEditing = useCallback(() => {
    const seconds = data?.interval_seconds ?? null
    if (seconds) {
      const inUnit = (['days', 'hours'] as const).find(u => seconds % UNIT_SECONDS[u] === 0)
      if (inUnit) {
        setUnit(inUnit)
        setAmount(String(seconds / UNIT_SECONDS[inUnit]))
      } else {
        // Not a whole number of hours: the note under the field states it exactly.
        setAmount('')
      }
    }
    setKeptSeconds(seconds)
    setWebhook(data?.webhook_url ?? '')
    save.clearError()
    setEditing(true)
  }, [data, save])

  /** PUT and DELETE answer the schedule as stored; anything else is not a confirmation. */
  const apply = useCallback(
    async (method: 'PUT' | 'DELETE', body?: unknown) => {
      const res = await vaultMutate<RotationSchedule>(url, method, body)
      if (!res || typeof res.secret_type !== 'string') {
        throw new Error('Unexpected response from the secret engine — change not confirmed.')
      }
      await revalidate(res, { revalidate: false })
    },
    [vaultMutate, url, revalidate],
  )

  const onSave = useCallback(() => {
    void save.run(
      async () => {
        // "1.5" hours is refused, not sent as 5400 seconds: NaN fails the check.
        const n = Number(amount)
        const seconds = keptSeconds ?? (Number.isInteger(n) ? n * UNIT_SECONDS[unit] : NaN)
        const webhookUrl = webhook.trim()
        const problem = scheduleProblem(seconds, webhookUrl)
        if (problem) throw new Error(problem)
        await apply('PUT', { interval_seconds: seconds, webhook_url: webhookUrl })
      },
      { fallback: 'Could not set the rotation schedule', onSuccess: () => setEditing(false) },
    )
  }, [save, keptSeconds, amount, unit, webhook, apply])

  const onClear = useCallback(() => {
    void clear.run(() => apply('DELETE'), {
      fallback: 'Could not clear the rotation schedule',
      onSuccess: () => setClearOpen(false),
    })
  }, [clear, apply])

  let body: React.ReactNode
  if (isLoading) {
    body = <p className="text-sm text-ink-faint">Loading…</p>
  } else if (error || !data) {
    body = (
      <LoadError error={error} what="the rotation schedule" onRetry={() => void revalidate()} />
    )
  } else if (data.secret_type === 'EPHEMERAL') {
    body = (
      <p className="text-sm text-ink-muted">
        This secret is ephemeral: it expires rather than rotates, so it takes no schedule.
      </p>
    )
  } else {
    const due = data.next_rotation_at ? new Date(data.next_rotation_at) : null
    const overdue = due !== null && due.getTime() <= Date.now()
    body = (
      <>
        <p className="text-xs text-ink-muted">
          A schedule belongs to the region it was set in: another region neither shows it nor
          sends its reminders.
        </p>
        {data.interval_seconds !== null ? (
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <dt className="text-xs text-ink-faint">Rotate every</dt>
              <dd className="text-sm text-ink">{formatInterval(data.interval_seconds)}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-faint">Next due</dt>
              <dd className="font-mono text-sm text-ink tabular">
                {due ? due.toLocaleString() : '—'}
                {overdue && (
                  <span className="ml-2 font-sans text-xs font-medium text-danger-600 dark:text-danger-400">
                    overdue
                  </span>
                )}
              </dd>
            </div>
            <div className="sm:col-span-2 min-w-0">
              <dt className="text-xs text-ink-faint">Reminder webhook</dt>
              <dd className="font-mono text-sm text-ink break-all">{data.webhook_url}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-faint">Last rotated</dt>
              <dd className="font-mono text-sm text-ink tabular">
                {data.last_rotated_at ? new Date(data.last_rotated_at).toLocaleString() : 'Never'}
              </dd>
            </div>
          </dl>
        ) : (
          !editing && (
            <p className="text-sm text-ink-muted">
              No schedule in this region. Set one and the vault posts a reminder to your webhook
              whenever this secret is due for rotation.
            </p>
          )
        )}

        {editing ? (
          <div className="space-y-3">
            <div className="flex items-end gap-2">
              <div className="w-32">
                <Input
                  id="rotation-amount"
                  label="Rotate every"
                  type="number"
                  inputMode="numeric"
                  min={1}
                  step={1}
                  value={amount}
                  onChange={e => {
                    setAmount(e.target.value)
                    setKeptSeconds(null)
                  }}
                />
              </div>
              <select
                aria-label="Interval unit"
                value={unit}
                onChange={e => {
                  setUnit(e.target.value as IntervalUnit)
                  setKeptSeconds(null)
                }}
                className="px-3 py-2.5 text-sm rounded-lg border border-line-strong bg-surface text-ink focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
              >
                <option value="hours">hours</option>
                <option value="days">days</option>
              </select>
            </div>
            {keptSeconds !== null && keptSeconds % UNIT_SECONDS.hours !== 0 && (
              <p className="text-xs text-ink-muted">
                Now every {formatInterval(keptSeconds)}, which is not a whole number of hours. It
                is kept unless you enter a new interval.
              </p>
            )}
            <p className="text-xs text-ink-muted">
              Between 1 hour and 10 years, in whole hours or days. A shorter interval brings the
              next reminder forward; a longer one takes effect from the next rotation.
            </p>
            <Input
              id="rotation-webhook"
              label="Reminder webhook"
              type="url"
              mono
              autoComplete="off"
              spellCheck={false}
              placeholder="https://hooks.example.com/rotate"
              value={webhook}
              onChange={e => setWebhook(e.target.value)}
              hint="HTTPS on port 443, to a public address. The vault POSTs here when the secret is due."
            />
            <ErrorBanner message={save.error} onDismiss={save.clearError} />
            <div className="flex items-center gap-2">
              <Button size="sm" loading={save.pending} onClick={onSave}>
                Save schedule
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <Button size="sm" variant="secondary" onClick={startEditing}>
              {data.interval_seconds !== null ? 'Change schedule' : 'Set schedule'}
            </Button>
            {data.interval_seconds !== null && (
              <Button size="sm" variant="ghost" onClick={() => setClearOpen(true)}>
                Clear schedule
              </Button>
            )}
          </div>
        )}
        <ConfirmModal
          open={clearOpen}
          onClose={() => {
            setClearOpen(false)
            clear.clearError()
          }}
          onConfirm={onClear}
          title="Clear rotation schedule"
          description={`Stop rotation reminders for "${path}"? Its interval and webhook URL are discarded.`}
          confirmLabel="Clear schedule"
          loading={clear.pending}
          error={clear.error}
        />
      </>
    )
  }

  return (
    <section aria-labelledby="rotation-schedule-heading" className="border-t border-line pt-4 space-y-3">
      <h3 id="rotation-schedule-heading" className="text-sm font-medium text-ink">
        Rotation schedule
      </h3>
      {body}
    </section>
  )
}

// ---------------------------------------------------------------------------
// Editor

function SecretEditor({ path, onDeleted }: { path: string; onDeleted: () => void }) {
  const vaultMutate = useVaultMutate()
  const { mutate: globalMutate } = useSWRConfig()

  // Encoding refuses a '.' or '..' segment, and a listed path can hold one if a
  // raw client wrote it. Show that as an error; it must never throw out of render.
  const [dataKey, pathError] = useMemo((): [string | null, Error | null] => {
    try {
      return [api.secret.data(path), null]
    } catch (e) {
      return [null, e instanceof Error ? e : new Error(String(e))]
    }
  }, [path])
  const { data, error, isLoading, mutate: revalidate } = useVaultSWR<SecretReadResponse>(dataKey)

  const [fields, setFields] = useState<Field[]>([])
  const [jsonMode, setJsonMode] = useState(false)
  const [jsonText, setJsonText] = useState('')
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [decodeError, setDecodeError] = useState('')

  const save = useAsyncAction()
  const del = useAsyncAction()

  // Decode once per response rather than on every render. A bad blob surfaces
  // as an inline error; it must never throw out of render.
  const decoded = useMemo(() => {
    if (!data?.data) return null
    return decodeSecretBlob(data.data)
  }, [data?.data])

  // Reset the editor when a new secret loads. Keyed on `path` too so switching
  // secrets never leaves the previous one's fields on screen.
  useEffect(() => {
    if (!decoded) return
    if (!decoded.ok) {
      setDecodeError(decoded.error)
      setFields([])
      setJsonText('')
      return
    }
    setDecodeError('')
    setFields(toFields(decoded.value))
    setJsonText(JSON.stringify(decoded.value, null, 2))
  }, [decoded, path])

  /** Throws with a user-facing message; callers run it inside useAsyncAction. */
  const buildPayload = useCallback((): Record<string, string> => {
    if (jsonMode) {
      const parsed = safeJsonParse<unknown>(jsonText)
      if (!parsed.ok) throw new Error('Invalid JSON — check the syntax')
      const value = parsed.value
      if (typeof value !== 'object' || value === null || Array.isArray(value)) {
        throw new Error('JSON must be an object of key/value pairs')
      }
      return value as Record<string, string>
    }
    return Object.fromEntries(fields.filter(f => f.k.trim()).map(f => [f.k, f.v]))
  }, [jsonMode, jsonText, fields])

  const onSave = useCallback(() => {
    void save.run(
      async () => {
        if (!dataKey) throw pathError
        const encoded = encodeSecretBlob(buildPayload())
        if (!encoded.ok) throw new Error(encoded.error)
        await vaultMutate(dataKey, 'POST', { data: encoded.value })
        await revalidate()
      },
      { fallback: 'Save failed' },
    )
  }, [save, buildPayload, vaultMutate, dataKey, pathError, revalidate])

  const onDelete = useCallback(() => {
    void del.run(
      async () => {
        const res = await vaultMutate<DeleteResponse>(api.secret.delete(path), 'POST', {
          versions: [],
        })

        // `POST /v1/secret/delete/*` answers 200 even when it deleted nothing,
        // so a status check alone is not proof of work. Treat a zero count as
        // the failure it is rather than reporting a success that never happened.
        //
        // Check the shape, not just the value: `mutate` returns null for an
        // empty body, and `res && res.count === 0` would let that through as a
        // success — reintroducing the bug for any response that isn't the one
        // we expect.
        if (!res || typeof res.count !== 'number') {
          throw new Error('Unexpected response from the secret engine — delete not confirmed.')
        }
        if (res.count === 0) {
          throw new Error(
            'Server accepted the request but deleted 0 versions — nothing was removed.',
          )
        }
        await globalMutate(api.secret.list())
      },
      {
        fallback: 'Delete failed',
        onSuccess: () => {
          setDeleteOpen(false)
          onDeleted()
        },
      },
    )
  }, [del, vaultMutate, path, globalMutate, onDeleted])

  if (pathError) {
    return <LoadError error={pathError} what="this secret" />
  }

  if (isLoading) {
    return <div className="py-12 text-center text-sm text-ink-faint">Loading…</div>
  }

  if (error) {
    return <LoadError error={error} what="this secret" onRetry={() => void revalidate()} />
  }

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-3">
        {/* Breadcrumb rather than a flat string. The guidance is to use one at
            three levels or more, and a secret path is exactly that: the folders
            it sits in are meaningful context, not punctuation. The leaf carries
            a lock so the secret itself is distinguishable at a glance from the
            path leading to it. */}
        <nav aria-label="Secret path" className="min-w-0">
          <ol className="flex items-center flex-wrap gap-x-1 gap-y-0.5 font-mono text-sm">
            {path.split('/').map((part, i, all) => {
              const last = i === all.length - 1
              return (
                <li key={i} className="flex items-center gap-1 min-w-0">
                  {i > 0 && (
                    <ChevronRight
                      className="w-3 h-3 shrink-0 text-ink-faint"
                      aria-hidden="true"
                    />
                  )}
                  {last ? (
                    <span className="inline-flex items-center gap-1.5 font-medium text-ink truncate">
                      <Lock className="w-3 h-3 shrink-0 text-brass" aria-hidden="true" />
                      {part}
                    </span>
                  ) : (
                    <span className="text-ink-faint truncate">{part}</span>
                  )}
                </li>
              )
            })}
          </ol>
        </nav>
        <button
          onClick={() => setJsonMode(m => !m)}
          aria-label={jsonMode ? 'Switch to field editor' : 'Switch to JSON editor'}
          aria-pressed={jsonMode}
          className={cn(
            'flex items-center gap-1 px-2 py-1 text-xs rounded-lg font-medium transition-colors focus-ring shrink-0',
            jsonMode ? 'bg-primary-600/10 text-primary-700' : 'text-ink-muted hover:bg-surface-2',
          )}
        >
          <Code2 className="w-3.5 h-3.5" aria-hidden="true" /> JSON
        </button>
      </div>

      {data && (
        <dl className="flex gap-4">
          <div>
            <dt className="text-xs text-ink-faint">Version</dt>
            <dd className="font-mono text-sm text-ink tabular">{data.version}</dd>
          </div>
          {data.created_at && (
            <div>
              <dt className="text-xs text-ink-faint">Created</dt>
              <dd className="font-mono text-sm text-ink tabular">
                {new Date(data.created_at).toLocaleString()}
              </dd>
            </div>
          )}
        </dl>
      )}

      {decodeError ? (
        // The read succeeded but the stored value is unreadable. Show it rather
        // than an empty editor, which would look like an empty secret and let
        // the user overwrite real data with {}.
        <ErrorBanner
          message={`Stored value could not be decoded (${decodeError}). Editing is disabled to avoid overwriting it.`}
        />
      ) : jsonMode ? (
        <textarea
          value={jsonText}
          onChange={e => setJsonText(e.target.value)}
          rows={12}
          aria-label="JSON editor"
          spellCheck={false}
          className="w-full px-3 py-2 text-sm font-mono rounded-lg border border-line-strong bg-surface text-ink focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500 resize-none"
        />
      ) : (
        <FieldEditor fields={fields} setFields={setFields} />
      )}

      <ErrorBanner message={save.error} onDismiss={save.clearError} />

      <div className="flex items-center gap-2">
        <Button size="sm" loading={save.pending} disabled={!!decodeError} onClick={onSave}>
          <Save className="w-3.5 h-3.5" aria-hidden="true" /> Save secret
        </Button>
        <Button variant="danger" size="sm" onClick={() => setDeleteOpen(true)}>
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" /> Delete secret
        </Button>
      </div>

      <RotationSchedulePanel path={path} />

      <ConfirmModal
        open={deleteOpen}
        onClose={() => {
          setDeleteOpen(false)
          del.clearError()
        }}
        onConfirm={onDelete}
        title="Delete secret"
        description={`Soft-delete the current version of "${path}"? Earlier versions are retained and the ciphertext is not erased.`}
        confirmText={path.split('/').pop()}
        confirmLabel="Delete"
        loading={del.pending}
        // A failed delete keeps the modal open, so the error must render inside
        // it — on the page behind, the backdrop hides it and the failure looks
        // like nothing happened.
        error={del.error}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Create

function NewSecretPanel({ onCreated }: { onCreated: (path: string) => void }) {
  const vaultMutate = useVaultMutate()
  const { mutate: globalMutate } = useSWRConfig()

  const [secretPath, setSecretPath] = useState('')
  const [environment, setEnvironment] = useState('INT')
  const [tagsInput, setTagsInput] = useState('')
  const [fields, setFields] = useState<Field[]>(() => [{ id: nextFieldId(), k: '', v: '' }])
  const create = useAsyncAction()

  const onCreate = useCallback(() => {
    const trimmed = secretPath.trim().replace(/^\/+|\/+$/g, '')
    if (!trimmed) return
    void create.run(
      async () => {
        const data = Object.fromEntries(fields.filter(f => f.k.trim()).map(f => [f.k, f.v]))
        const encoded = encodeSecretBlob(data)
        if (!encoded.ok) throw new Error(encoded.error)
        const tags = tagsInput
          .split(',')
          .map(t => t.trim().toLowerCase())
          .filter(Boolean)
        await vaultMutate(api.secret.data(trimmed), 'POST', {
          data: encoded.value,
          environment,
          tags,
        })
        await globalMutate(api.secret.list())
      },
      {
        fallback: 'Failed to create secret',
        onSuccess: () => onCreated(trimmed),
      },
    )
  }, [create, secretPath, fields, environment, tagsInput, vaultMutate, globalMutate, onCreated])

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <label htmlFor="new-secret-path" className="block text-xs font-medium text-ink-muted">
          Path
        </label>
        <input
          id="new-secret-path"
          value={secretPath}
          onChange={e => setSecretPath(e.target.value)}
          placeholder="myapp/database"
          autoComplete="off"
          spellCheck={false}
          className="w-full px-3 py-2.5 text-sm font-mono rounded-lg border border-line-strong bg-surface text-ink placeholder:text-ink-faint focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
        />
        <p className="text-xs text-ink-muted">
          Slashes create folders — environment is a separate field (not the path). Project tenants
          use INT / TEST / ACC; keep PROD in a production tenant.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div className="space-y-1.5">
          <label htmlFor="new-secret-env" className="block text-xs font-medium text-ink-muted">
            Environment
          </label>
          <select
            id="new-secret-env"
            value={environment}
            onChange={e => setEnvironment(e.target.value)}
            className="w-full px-3 py-2.5 text-sm rounded-lg border border-line-strong bg-surface text-ink focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
          >
            <option value="INT">INT</option>
            <option value="TEST">TEST</option>
            <option value="ACC">ACC</option>
            <option value="PROD">PROD</option>
          </select>
        </div>
        <div className="space-y-1.5">
          <label htmlFor="new-secret-tags" className="block text-xs font-medium text-ink-muted">
            Tags
          </label>
          <input
            id="new-secret-tags"
            value={tagsInput}
            onChange={e => setTagsInput(e.target.value)}
            placeholder="database, api-key"
            autoComplete="off"
            className="w-full px-3 py-2.5 text-sm rounded-lg border border-line-strong bg-surface text-ink placeholder:text-ink-faint focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
          />
          <p className="text-xs text-ink-muted">Comma-separated categories.</p>
        </div>
      </div>

      <FieldEditor fields={fields} setFields={setFields} />

      <ErrorBanner message={create.error} onDismiss={create.clearError} />

      <div className="flex items-center gap-3">
        <Button loading={create.pending} onClick={onCreate} disabled={!secretPath.trim()}>
          Create secret
        </Button>
        {!secretPath.trim() && (
          <span className="text-xs text-ink-muted">Give it a path first.</span>
        )}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Page

export default function SecretsPage() {
  const listKey = api.secret.list()
  const { data: listData, error: listError, isLoading: listLoading } = useVaultSWR<SecretListResponse>(listKey)

  const [selectedPath, setSelectedPath] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())

  // Rebuild only when the path list actually changes — not on every keystroke
  // in the editor, which is what the old inline O(n²) build did.
  const paths = useMemo(() => listData?.paths ?? [], [listData?.paths])
  const secretMeta = useMemo(() => {
    const map = new Map<string, { environment?: string; tags?: string[] }>()
    for (const s of listData?.secrets ?? []) {
      map.set(s.path, { environment: s.environment, tags: s.tags })
    }
    return map
  }, [listData?.secrets])

  const [filter, setFilter] = useState('')
  const [envFilter, setEnvFilter] = useState('')
  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return paths.filter(p => {
      if (q && !p.toLowerCase().includes(q)) return false
      if (envFilter) {
        const env = secretMeta.get(p)?.environment?.toUpperCase()
        if (env !== envFilter) return false
      }
      return true
    })
  }, [paths, filter, envFilter, secretMeta])

  // Built from the FILTERED list, not filtered afterwards: pruning a finished
  // tree leaves folders whose children have all been removed, so a search for
  // "redis" would still render an empty "prod" branch to click into.
  const tree = useMemo(() => buildSecretTree(filtered), [filtered])

  // A search should show its results, not make the user expand three folders to
  // find them. Any active filter expands every branch on the way down.
  useEffect(() => {
    if (!filter.trim()) return
    const branches = new Set<string>()
    for (const p of filtered) {
      const parts = p.split('/')
      for (let i = 1; i < parts.length; i++) branches.add(parts.slice(0, i).join('/'))
    }
    setExpanded(prev => new Set([...prev, ...branches]))
  }, [filter, filtered])

  const onToggle = useCallback((path: string) => {
    setExpanded(prev => {
      const next = new Set(prev)
      if (next.has(path)) next.delete(path)
      else next.add(path)
      return next
    })
  }, [])

  const onSelect = useCallback((path: string) => {
    setSelectedPath(path)
    setCreating(false)
  }, [])

  const startCreating = useCallback(() => {
    setCreating(true)
    setSelectedPath(null)
  }, [])

  // Reveal and select a newly created secret, expanding its folders.
  const handleCreated = useCallback((path: string) => {
    setCreating(false)
    setSelectedPath(path)
    setExpanded(prev => new Set([...prev, ...ancestorsOf(path)]))
  }, [])

  const handleDeleted = useCallback(() => {
    setSelectedPath(null)
  }, [])

  // Auto-expand to the selection (e.g. after create) without clobbering
  // folders the user opened themselves.
  const lastAutoExpanded = useRef<string | null>(null)
  useEffect(() => {
    if (!selectedPath || lastAutoExpanded.current === selectedPath) return
    lastAutoExpanded.current = selectedPath
    const ancestors = ancestorsOf(selectedPath)
    if (ancestors.length > 0) {
      setExpanded(prev => new Set([...prev, ...ancestors]))
    }
  }, [selectedPath])

  return (
    <div className="max-w-7xl space-y-6">
      <PageHeader
        title="Secrets"
        description="Every password, key and certificate your organisation stores, encrypted and organised into folders."
        guide={
          <>
            <p>
              A <strong>secret</strong> is any value you would not want written down in
              plain text: a database password, an API key, a certificate.
            </p>
            <p>
              Everything here is encrypted before it is stored, with a key that
              belongs to your organisation alone. Nobody else can read these —
              not other tenants, and not someone with a copy of the database.
            </p>
            <p>
              Paths work like folders. <strong>prod/database/password</strong> keeps your
              production database password separate from
              <strong> staging/database/password</strong>.
            </p>
          </>
        }
        actions={
          <Button onClick={startCreating}>
            <Plus className="w-4 h-4" aria-hidden="true" />
            Create secret
          </Button>
        }
      />

      {/* A fixed 20rem rail rather than a third of the grid. Paths are deep and
          nest — at lg:col-span-1 "prod / postgres / primary" wrapped, while the
          editor beside it had width to spare. */}
      <div className="grid grid-cols-1 lg:grid-cols-[20rem_minmax(0,1fr)] gap-6 items-start">
        <Card className="lg:sticky lg:top-6">
          <CardHeader className="flex-col items-stretch gap-3 py-3">
            <div className="flex items-center justify-between">
              <CardTitle>Secret paths</CardTitle>
              {paths.length > 0 && (
                <span className="text-xs font-mono text-ink-faint tabular-nums">
                  {filter.trim() ? `${filtered.length}/${paths.length}` : paths.length}
                </span>
              )}
            </div>
            {/* Search earns its place the moment a tenant has more than a
                screenful: without it the only way to find a path is to expand
                every folder and read. */}
            {paths.length > 0 && (
              <div className="space-y-2">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-faint"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    value={filter}
                    onChange={e => setFilter(e.target.value)}
                    placeholder="Filter paths…"
                    aria-label="Filter secret paths"
                    className="w-full pl-9 pr-2.5 py-2 text-sm rounded-lg border border-line-strong bg-surface-2 text-ink placeholder:text-ink-faint transition-colors focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
                  />
                </div>
                <select
                  value={envFilter}
                  onChange={e => setEnvFilter(e.target.value)}
                  aria-label="Filter by environment"
                  className="w-full px-2.5 py-2 text-sm rounded-lg border border-line-strong bg-surface-2 text-ink focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500"
                >
                  <option value="">All environments</option>
                  <option value="INT">INT</option>
                  <option value="TEST">TEST</option>
                  <option value="ACC">ACC</option>
                  <option value="PROD">PROD</option>
                </select>
              </div>
            )}
          </CardHeader>
          {/* Scrolls on its own so a long tree never pushes the editor off the
              page, and the two panels stay side by side however deep it gets. */}
          <CardBody className="max-h-[calc(100vh-16rem)] overflow-y-auto">
            {listLoading ? (
              <div className="text-xs text-ink-faint text-center py-8">Loading…</div>
            ) : listError ? (
              // Distinct from the empty state below: "no secrets" and "the list
              // request failed" look identical to a user otherwise, and the
              // second one is not something to fix by creating a secret.
              <LoadError error={listError} what="secrets" />
            ) : tree.length === 0 && filter.trim() ? (
              <EmptyState
                icon={Search}
                title="No matching paths"
                description={`Nothing under this vault matches “${filter.trim()}”.`}
                action={
                  <Button size="sm" variant="secondary" onClick={() => setFilter('')}>
                    Clear filter
                  </Button>
                }
              />
            ) : tree.length === 0 ? (
              <EmptyState
                icon={Lock}
                title="No secrets yet"
                description="No secrets under this prefix yet. Write your first secret to see it here."
                action={
                  <Button size="sm" onClick={startCreating}>
                    <Plus className="w-3.5 h-3.5" aria-hidden="true" /> Create secret
                  </Button>
                }
              />
            ) : (
              <ul className="space-y-0.5" role="tree" aria-label="Secret paths">
                {tree.map(node => (
                  <TreeRow
                    key={node.path}
                    node={node}
                    depth={0}
                    selected={selectedPath}
                    expanded={expanded}
                    onSelect={onSelect}
                    onToggle={onToggle}
                  />
                ))}
              </ul>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>
              {creating ? 'Create secret' : selectedPath ? 'Edit secret' : 'Select a secret'}
            </CardTitle>
          </CardHeader>
          <CardBody>
            {creating ? (
              <NewSecretPanel onCreated={handleCreated} />
            ) : selectedPath ? (
              // Remount on path change so no editor state leaks between secrets.
              <SecretEditor key={selectedPath} path={selectedPath} onDeleted={handleDeleted} />
            ) : (
              // Held at the editor's rough height so choosing a secret does not
              // make the panel jump from a stub to a full form.
              <div className="min-h-[20rem] flex items-center justify-center">
                <EmptyState
                  icon={Lock}
                  title="No secret selected"
                  description="Pick a path on the left to view or edit it — values stay masked until you reveal them."
                  action={
                    <Button size="sm" variant="secondary" onClick={startCreating}>
                      <Plus className="w-3.5 h-3.5" aria-hidden="true" /> Create secret
                    </Button>
                  }
                />
              </div>
            )}
          </CardBody>
        </Card>
      </div>
    </div>
  )
}
