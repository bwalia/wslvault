'use client'

import { useState } from 'react'
import { Fingerprint, Pencil, Plus, Trash2, Cloud, KeyRound } from 'lucide-react'

import { useAuth } from '@/contexts/AuthContext'
import { useVaultSWR, useVaultMutate } from '@/hooks/useVaultSWR'
import { Card, CardHeader, CardTitle, CardBody } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Input'
import { Modal } from '@/components/ui/Modal'
import { ConfirmModal } from '@/components/ui/ConfirmModal'
import { Skeleton } from '@/components/ui/Skeleton'
import { api } from '@/lib/api'
import { ApiError, errorMessage } from '@/lib/fetcher'
import {
  TapAgain,
  afterRequest,
  ceremonyError,
  allowPrompt,
  createPasskey,
  forgetPasskeyDevice,
  passkeysSupported,
  rememberPasskeyDevice,
} from '@/lib/webauthn'

interface Passkey {
  /** Hex credential id: what the routes take. */
  id: string
  label: string
  /** Synced through a password manager (iCloud Keychain, Google), not one device. */
  synced: boolean
  created_at: string
  last_used_at: string | null
}

/** A name for the passkey this device is about to make. Editable before saving. */
function suggestedLabel(): string {
  if (typeof navigator === 'undefined') return 'Passkey'
  const ua = navigator.userAgent
  if (/iPhone/.test(ua)) return 'iPhone'
  if (/iPad/.test(ua)) return 'iPad'
  if (/Android/.test(ua)) return 'Android phone'
  if (/Macintosh/.test(ua)) return 'Mac'
  if (/Windows/.test(ua)) return 'Windows PC'
  if (/Linux/.test(ua)) return 'Linux computer'
  return 'Passkey'
}

function when(iso: string | null): string {
  if (!iso) return 'never'
  return new Date(iso).toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  })
}

/**
 * The passkeys of the key this session is signed in with.
 *
 * Adding one takes that API key, as enrolling an authenticator app does: a
 * passkey is a lasting way in, so a session token alone (left open on a shared
 * machine, or stolen) must not be enough to add one. The key is sent once, to
 * start the registration, and never stored. Removing one needs a sign-in in
 * the last few minutes instead; the server says when that is missing
 * (`reauth_required`), and the answer here is to sign in again and come
 * straight back.
 */
export function PasskeyManager({ onChange }: { onChange?: () => void }) {
  const { logout, returnAfterSignIn } = useAuth()
  const vaultMutate = useVaultMutate()
  const { data, error, isLoading, mutate: reload } = useVaultSWR<{ passkeys: Passkey[] }>(
    api.identity.passkeys(),
    { shouldRetryOnError: false },
  )

  const [adding, setAdding] = useState(false)
  const [label, setLabel] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [needsSignIn, setNeedsSignIn] = useState(false)
  const [renaming, setRenaming] = useState<Passkey | null>(null)
  const [renameError, setRenameError] = useState('')
  /** Set when the browser wants one more click to show its passkey prompt. */
  const [resume, setResume] = useState<(() => Promise<void>) | null>(null)
  const [removing, setRemoving] = useState<Passkey | null>(null)

  const supported = passkeysSupported()
  const passkeys = data?.passkeys ?? []

  /** Say what went wrong, in words a person can act on. A dismissed
   *  browser prompt is not an error: nothing happened. */
  const fail = (err: unknown, fallback: string) => {
    if (err instanceof ApiError) {
      if (err.code === 'reauth_required') setNeedsSignIn(true)
      else if (err.isAuthError) logout()
      else if (err.code === 'api_key_required')
        setMessage('That is not the API key this session signed in with. Enter the key you signed in with.')
      else if (err.code === 'not_an_api_key') setNeedsSignIn(true)
      else if (err.code === 'last_factor')
        setMessage(
          'This is the only way this key can sign in. Add another passkey first, then remove this one.',
        )
      else setMessage(errorMessage(err, fallback))
      return
    }
    if (err instanceof TapAgain) {
      const go = err.resume
      setResume(() => go)
      return
    }
    const text = ceremonyError(err)
    if (text) setMessage(text)
  }

  const changed = async () => {
    await reload()
    onChange?.()
  }

  const add = async () => {
    setBusy(true)
    setMessage('')
    setResume(null)
    try {
      const started = await vaultMutate<{ challenge: string; options: unknown }>(
        api.identity.passkeyRegistration(),
        'POST',
        { api_key: apiKey.trim() },
      )
      if (!started?.challenge) throw new Error('The server did not start the registration.')
      const name = label.trim() || suggestedLabel()
      await afterRequest(async () => {
        const credential = await createPasskey(started.options)
        await vaultMutate(api.identity.passkeys(), 'POST', {
          challenge: started.challenge,
          label: name,
          credential,
        })
        // This browser holds a passkey here now: its sign-in page will ask
        // for it by itself.
        rememberPasskeyDevice()
        setAdding(false)
        setLabel('')
        // The key has done its job: don't keep a live credential in state.
        setApiKey('')
        await changed()
      })
    } catch (err) {
      fail(err, 'Could not add the passkey')
    } finally {
      setBusy(false)
    }
  }

  /** The same registration, its prompt opened by this click. Nothing is
   *  awaited before `go()`, which would lose the click again. */
  const continueAdding = () => {
    const go = resume
    if (!go) return
    setResume(null)
    setMessage('')
    setBusy(true)
    go()
      .catch(err => fail(err, 'Could not add the passkey'))
      .finally(() => setBusy(false))
  }

  const rename = async (next: string) => {
    if (!renaming) return
    setBusy(true)
    setMessage('')
    try {
      await vaultMutate(api.identity.passkey(renaming.id), 'PATCH', { label: next.trim() })
      setRenaming(null)
      await changed()
    } catch (err) {
      if (err instanceof ApiError && err.code === 'passkey_not_found') {
        setRenaming(null)
        setMessage('That passkey has been removed, so there is nothing to rename.')
        await reload()
      } else if (err instanceof ApiError && err.isAuthError) {
        logout()
      } else {
        // Shown in the dialog, which stays open: the card behind it is hidden.
        setRenameError(errorMessage(err, 'Could not rename the passkey'))
      }
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    if (!removing) return
    setBusy(true)
    setMessage('')
    try {
      await vaultMutate(api.identity.passkey(removing.id), 'DELETE')
      // It may have been this browser's: stop opening the prompt by itself
      // until a passkey signs in here again.
      forgetPasskeyDevice()
      setRemoving(null)
      await changed()
    } catch (err) {
      setRemoving(null)
      fail(err, 'Could not remove the passkey')
    } finally {
      setBusy(false)
    }
  }

  const signInAgain = () => {
    returnAfterSignIn('/mfa')
    logout()
    // Signing straight back in is the point here: a passkey sign-in counts.
    allowPrompt()
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Passkeys</CardTitle>
      </CardHeader>
      <CardBody className="space-y-4">
        <p className="text-sm text-ink-muted leading-relaxed">
          A passkey signs you in with your fingerprint, face or device PIN instead of a
          code, and cannot be phished: it only ever works on this vault. Once this key
          has one, signing in asks for it. Add two — say your phone and your laptop — so
          losing one device does not lock you out.
        </p>

        {!supported && (
          <p className="text-sm text-warn-700 dark:text-warn-500">
            This browser cannot use passkeys. Open the vault in a current version of
            Safari, Chrome, Edge or Firefox.
          </p>
        )}

        {needsSignIn && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border border-line bg-surface-2 text-sm text-ink"
          >
            <span>For your security, sign in again with your API key to change your passkeys.</span>
            <Button size="sm" onClick={signInAgain}>
              Sign in again
            </Button>
          </div>
        )}

        {message && (
          <p role="alert" className="text-sm text-danger-700 dark:text-danger-400">
            {message}
          </p>
        )}

        {isLoading ? (
          <Skeleton className="h-12 w-full" />
        ) : error ? (
          <p className="text-sm text-ink-muted">
            {error.status === 403
              ? 'Passkeys belong to a session signed in with an API key. Sign in again with your API key to see them.'
              : 'Could not load this key’s passkeys.'}
          </p>
        ) : passkeys.length === 0 ? (
          <p className="text-sm text-ink-muted">This key has no passkeys yet.</p>
        ) : (
          <ul className="divide-y divide-line border border-line rounded-lg">
            {passkeys.map(p => (
              <li key={p.id} className="flex items-center gap-3 p-3">
                <span className="shrink-0 w-9 h-9 rounded-lg bg-surface-2 border border-line flex items-center justify-center">
                  {p.synced ? (
                    <Cloud className="w-4 h-4 text-ink-muted" aria-hidden="true" />
                  ) : (
                    <KeyRound className="w-4 h-4 text-ink-muted" aria-hidden="true" />
                  )}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-ink truncate">{p.label}</p>
                  <p className="text-xs text-ink-muted">
                    {p.synced ? 'Synced passkey' : 'Security key'} · added {when(p.created_at)} ·
                    last used {when(p.last_used_at)}
                  </p>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={`Rename ${p.label}`}
                  onClick={() => setRenaming(p)}
                >
                  <Pencil className="w-4 h-4" aria-hidden="true" />
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={`Remove ${p.label}`}
                  onClick={() => setRemoving(p)}
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        )}

        {adding ? (
          <div className="space-y-3 p-3 border border-line rounded-lg">
            <Input
              label="Name"
              value={label}
              onChange={e => setLabel(e.target.value)}
              placeholder={suggestedLabel()}
              maxLength={64}
              // Already sent with the registration waiting for Continue.
              disabled={Boolean(resume)}
              hint="So you can tell your passkeys apart. You can change it later."
              autoFocus
            />
            <Input
              label="API key"
              type="password"
              autoComplete="off"
              placeholder="wslv_…"
              value={apiKey}
              onChange={e => setApiKey(e.target.value)}
              hint="The key this session signed in with. Adding a passkey is authorised by it, so it has to be entered here. It is never stored."
            />
            {resume && (
              <p className="text-sm text-ink-muted">
                Press Continue to open your passkey prompt.
              </p>
            )}
            <div className="flex gap-2">
              {resume ? (
                <Button onClick={continueAdding} loading={busy}>
                  <Fingerprint className="w-4 h-4" aria-hidden="true" />
                  Continue
                </Button>
              ) : (
                <Button
                  onClick={() => void add()}
                  loading={busy}
                  disabled={!supported || !apiKey.trim() || busy}
                >
                  <Fingerprint className="w-4 h-4" aria-hidden="true" />
                  Create passkey
                </Button>
              )}
              <Button
                variant="ghost"
                onClick={() => {
                  setAdding(false)
                  setApiKey('')
                  setResume(null)
                  setMessage('')
                }}
              >
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <Button
            variant="secondary"
            onClick={() => {
              setAdding(true)
              setLabel(suggestedLabel())
            }}
            disabled={!supported || Boolean(error)}
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Add a passkey
          </Button>
        )}
      </CardBody>

      <RenameModal
        // Remounted per passkey, so the field starts from its current name.
        key={renaming?.id ?? 'none'}
        passkey={renaming}
        busy={busy}
        error={renameError}
        onClose={() => {
          setRenaming(null)
          setRenameError('')
        }}
        onSave={next => {
          setRenameError('')
          void rename(next)
        }}
      />

      <ConfirmModal
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => void remove()}
        title="Remove this passkey?"
        description={`“${removing?.label ?? ''}” will stop working for this key straight away, on every device it is synced to. To use it again you would have to add it again.`}
        confirmLabel="Remove"
        danger
        loading={busy}
      />
    </Card>
  )
}

function RenameModal({
  passkey,
  busy,
  error,
  onClose,
  onSave,
}: {
  passkey: Passkey | null
  busy: boolean
  error: string
  onClose: () => void
  onSave: (label: string) => void
}) {
  const [value, setValue] = useState(passkey?.label ?? '')
  const valid = value.trim().length > 0 && value.trim().length <= 64
  return (
    <Modal
      open={passkey !== null}
      onClose={onClose}
      title="Rename passkey"
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => onSave(value)} loading={busy} disabled={!valid}>
            Save
          </Button>
        </>
      }
    >
      <Input
        label="Name"
        value={value}
        onChange={e => setValue(e.target.value)}
        maxLength={64}
        autoFocus
      />
      {error && (
        <p role="alert" className="mt-3 text-sm text-danger-700 dark:text-danger-400">
          {error}
        </p>
      )}
    </Modal>
  )
}
