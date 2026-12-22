'use client'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Eye, EyeOff, AlertCircle, ShieldCheck, KeyRound, Fingerprint } from 'lucide-react'
import { useAuth, type MfaChallenge } from '@/contexts/AuthContext'
import { api } from '@/lib/api'
import { ApiError } from '@/lib/fetcher'
import {
  TapAgain,
  ceremonyError,
  forgetPasskeyDevice,
  passkeyDevice,
  passkeysSupported,
  promptQuiet,
  quietPrompt,
} from '@/lib/webauthn'

/** Refusals that mean this browser's passkey cannot sign in alone: an
 *  administrator's key, or a passkey no longer held. The page stops opening
 *  the prompt by itself; the button still works. */
const STOP_AUTO = new Set(['passkey_needs_api_key', 'passkey_not_accepted', 'passkey_revoked'])
import { Button } from '@/components/ui/Button'
import { motion } from 'framer-motion'
import { panel } from '@/lib/motion'
import { VaultDoor } from '@/components/VaultDoor'
import { OtpInput } from '@/components/ui/OtpInput'

export default function LoginPage() {
  const { login, verifyMfa, verifyPasskey, signInWithPasskey, isAuthenticated } = useAuth()
  const [apiKey, setApiKey] = useState('')
  const [show, setShow] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  /** Set once the key is accepted and a second factor is outstanding. */
  const [pending, setPending] = useState<MfaChallenge | null>(null)
  /** Set when the browser wants one more click to show its passkey prompt. */
  const [resume, setResume] = useState<(() => Promise<void>) | null>(null)
  /** Whether the page has opened (or should no longer open) the passkey
   *  prompt by itself: once per page at most. */
  const autoTried = useRef(false)
  const challenge = pending?.challenge ?? null
  /**
   * Whether this vault offers passkeys, and this browser can use them. Asked
   * once: the button is not shown on a vault that would answer 404.
   */
  const [passkeysOn, setPasskeysOn] = useState(false)
  useEffect(() => {
    if (!passkeysSupported()) return
    let live = true
    fetch(api.identity.passkeyAvailable(), { cache: 'no-store' })
      .then(res => {
        if (live && res.ok) setPasskeysOn(true)
      })
      .catch(() => {
        // Unreachable API: the key form reports that on submit.
      })
    return () => {
      live = false
    }
  }, [])
  const offersPasskey = Boolean(
    pending?.methods.includes('passkey') && pending.passkeyOptions && passkeysSupported(),
  )
  const offersCode = pending ? pending.methods.includes('totp') : false
  const [code, setCode] = useState('')
  /**
   * Whether the user is entering a recovery code instead of an app code.
   *
   * The two cannot share a control. A recovery code is base32 with a hyphen and
   * longer than six characters, so it does not fit six digit boxes — and this
   * field is the only way back in for someone whose phone is gone. Boxes for
   * the common case, a plain field one click away for the case that matters
   * most when it happens.
   */
  const [useRecovery, setUseRecovery] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    // A key sign-in replaces any passkey sign-in left waiting for a click,
    // and one the page would otherwise open by itself.
    setResume(null)
    autoTried.current = true
    setLoading(true)
    try {
      const result = await login(apiKey)
      if (result) {
        // The key was right; the login just is not finished. Move to the
        // second-factor step rather than reporting anything as an error.
        setPending(result)
        if (result.methods.includes('passkey') && !result.methods.includes('totp') && !passkeysSupported()) {
          setError('This key signs in with a passkey, and this browser cannot use passkeys.')
        } else if (
          result.methods.includes('passkey') &&
          result.passkeyOptions &&
          passkeysSupported()
        ) {
          // Ask for the passkey straight away rather than waiting for a
          // click. Where the browser will not open its prompt unasked, the
          // refusal comes back at once and the button below is still there.
          await answerWithPasskey(result)
        }
      }
    } catch (err) {
      setError(
        (err instanceof Error && ceremonyError(err)) || 'Sign-in failed. Check the key and try again.',
      )
    } finally {
      setLoading(false)
    }
  }

  const submitCode = useCallback(
    async (entered: string) => {
      if (!challenge) return

      // Refuse to spend the challenge on something that cannot be right. It is
      // single-use, so submitting three typed digits does not just fail — it
      // destroys the challenge and sends the user back to re-enter their key,
      // which reads as "my key stopped working" rather than "finish typing".
      const looksComplete =
        /^\d{6}$/.test(entered) || /^[0-9A-Za-z]{4,}-?[0-9A-Za-z]{4,}$/.test(entered)
      if (!looksComplete) {
        setError('Enter the full 6-digit code, or a complete recovery code.')
        return
      }

      setError('')
      setLoading(true)
      try {
        await verifyMfa(challenge, entered)
      } catch (err) {
        // A challenge is single-use, so a wrong code invalidates it. Send the
        // user back to the key rather than letting them retype into a challenge
        // the server has already discarded.
        setPending(null)
        setCode('')
        setUseRecovery(false)
        setError(
          err instanceof Error
            ? `${err.message} Enter your API key again to retry.`
            : 'That code was not accepted. Enter your API key again to retry.',
        )
      } finally {
        setLoading(false)
      }
    },
    [challenge, verifyMfa],
  )

  const handleVerify = (e: React.FormEvent) => {
    e.preventDefault()
    void submitCode(code)
  }

  /** Answer the login's challenge with a passkey. */
  const answerWithPasskey = async (answering: MfaChallenge | null = pending) => {
    if (!answering) return
    setError('')
    setLoading(true)
    try {
      await verifyPasskey(answering)
    } catch (err) {
      const message = ceremonyError(err)
      if (err instanceof DOMException) {
        // Nothing reached the server: the challenge stands, try again.
        if (message) setError(message)
      } else {
        // The server refused it, which spends the challenge.
        setPending(null)
        setCode('')
        setError(`${message ?? 'That passkey was not accepted.'} Enter your API key again to retry.`)
      }
    } finally {
      setLoading(false)
    }
  }

  const passkeyFailed = useCallback((err: unknown) => {
    if (err instanceof TapAgain) {
      const go = err.resume
      setResume(() => go)
      return
    }
    if (err instanceof ApiError && err.code && STOP_AUTO.has(err.code)) forgetPasskeyDevice()
    const message = ceremonyError(err)
    if (message) setError(message)
  }, [])

  /** Sign in with a passkey alone. `auto`: the page opened the prompt, not a click. */
  const passkeySignIn = useCallback(
    async (auto = false) => {
      setError('')
      setResume(null)
      setLoading(true)
      try {
        await signInWithPasskey()
      } catch (err) {
        // Dismissed (a refusal with no prompt shown is `TapAgain` instead):
        // not by itself again, in this tab or any other, until a passkey
        // signs in here again. Its passkey may be gone from this device, or
        // the person at this browser may not be the one who added it.
        if (auto && err instanceof DOMException) {
          quietPrompt()
          forgetPasskeyDevice()
        }
        passkeyFailed(err)
      } finally {
        setLoading(false)
      }
    },
    [signInWithPasskey, passkeyFailed],
  )

  /**
   * Open the passkey prompt as the page opens, on a browser that has signed
   * in here with a passkey before: signing in is then one touch, as on an
   * Apple or Google sign-in page. Once per page, and never after a sign-out
   * or a dismissal in this tab. Where the browser will not open it unasked
   * (Safari, at times), the one-press Continue button is left instead.
   */
  useEffect(() => {
    if (isAuthenticated || !passkeysOn || autoTried.current) return
    if (!passkeyDevice() || promptQuiet()) return
    autoTried.current = true
    void passkeySignIn(true)
  }, [isAuthenticated, passkeysOn, passkeySignIn])

  /** The same sign-in, its prompt opened by this click. Nothing is awaited
   *  before `go()`, which would lose the click again. */
  const continuePasskey = () => {
    const go = resume
    if (!go) return
    setResume(null)
    setError('')
    setLoading(true)
    go()
      .catch(passkeyFailed)
      .finally(() => setLoading(false))
  }

  // The key is valid and demands a second factor, but none is enrolled — the
  // API answers 403 naming the endpoint to call (api_keys.rs:1571). That is an
  // instruction a person cannot act on, so it is replaced with a link. Matched
  // on the endpoint path rather than the whole sentence: the wording may be
  // reworded, the route is what the message is about.
  const needsEnrolment = error.includes('mfa/totp/enroll')

  return (
    <motion.div
      variants={panel}
      initial="hidden"
      animate="visible"
      className="w-full max-w-md"
    >
      {/* Below lg the vault panel is hidden, so this is the only mark the
              user sees — the real door, small, rather than a generic padlock. */}
          <div className="lg:hidden flex items-center gap-3 mb-8">
            <VaultDoor className="w-11 h-11" />
            <span className="font-display text-lg font-semibold tracking-tight text-ink">
              WSL<span className="text-brass-dim dark:text-brass">Vault</span>
            </span>
          </div>

          <h2 className="font-display text-[clamp(1.75rem,1.25rem+2vw,2.6rem)] font-semibold tracking-tight text-ink">
            {challenge ? 'One more step' : 'Sign in'}
          </h2>
          <p className="text-base text-ink-muted mt-1.5 mb-7 leading-relaxed">
            {challenge
              ? offersPasskey
                ? 'Confirm it is you with your passkey: your fingerprint, face or device PIN.'
                : offersCode
                  ? 'Open your authenticator app and enter the 6-digit number it is showing.'
                  : 'This key signs in with its passkey.'
              : 'Use the API key your vault operator gave you.'}
          </p>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 p-3 mb-4 rounded-lg border border-danger-100 bg-danger-50 dark:bg-danger-600/10 dark:border-danger-600/30 text-danger-700 dark:text-danger-400 text-sm"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              {needsEnrolment ? (
                <span>
                  This account needs an authenticator app before you can sign in.{' '}
                  <a href="/enroll" className="font-medium underline underline-offset-2 focus-ring rounded">
                    Set up your authenticator app
                  </a>
                </span>
              ) : (
                error
              )}
            </div>
          )}

          {challenge ? (
            <form onSubmit={handleVerify} className="space-y-4">
              {offersPasskey && (
                <Button
                  type="button"
                  className="w-full"
                  size="lg"
                  loading={loading}
                  onClick={() => void answerWithPasskey()}
                  // The one control on this step when the key has no
                  // authenticator app.
                  autoFocus={!offersCode}
                >
                  <Fingerprint className="w-5 h-5" aria-hidden="true" />
                  Use your passkey
                </Button>
              )}
              {offersPasskey && offersCode && (
                <p className="text-center text-sm text-ink-muted">or enter a code instead</p>
              )}
              {offersCode && (
              <div>
                <label
                  htmlFor={useRecovery ? 'recovery-code' : undefined}
                  className="block text-sm font-medium text-ink mb-3"
                >
                  {useRecovery ? 'Recovery code' : 'Authenticator code'}
                </label>

                {useRecovery ? (
                  <div className="relative">
                    <ShieldCheck
                      className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-faint"
                      aria-hidden="true"
                    />
                    <input
                      id="recovery-code"
                      type="text"
                      // Full keyboard: recovery codes are base32 with a hyphen,
                      // and a digits-only keypad makes the one credential a
                      // person reaches for after losing their phone physically
                      // untypeable on the device they still have.
                      inputMode="text"
                      autoCapitalize="characters"
                      autoCorrect="off"
                      spellCheck={false}
                      value={code}
                      onChange={e => setCode(e.target.value.replace(/[^0-9A-Za-z-]/g, ''))}
                      placeholder="XXXX-XXXX"
                      // The only field on this step.
                      autoFocus
                      className="w-full pl-10 pr-3 py-3.5 rounded-xl border border-line-strong bg-surface text-ink font-mono text-lg tracking-widest text-center placeholder:text-ink-faint transition-colors duration-200 focus:outline-none focus:border-brass focus:ring-4 focus:ring-brass/15"
                      required
                    />
                  </div>
                ) : (
                  <OtpInput
                    value={code}
                    onChange={setCode}
                    // Submits itself on the sixth digit. Typing six digits and
                    // then hunting for a button is a step nobody wants; the
                    // button stays for keyboard and assistive-tech users.
                    onComplete={submitCode}
                    disabled={loading}
                    autoFocus
                    invalid={Boolean(error)}
                  />
                )}

                <button
                  type="button"
                  onClick={() => {
                    setUseRecovery(r => !r)
                    setCode('')
                    setError('')
                  }}
                  className="mt-3 text-sm text-ink-muted hover:text-ink underline underline-offset-2 focus-ring rounded"
                >
                  {useRecovery
                    ? 'Use the code from my authenticator app'
                    : "I do not have my phone — use a recovery code"}
                </button>

                {/* Said here rather than only in an error, because by the time
                    the error appears the challenge is spent and the user is
                    back at the key field. Codes are scoped to one API key, and
                    anyone who belongs to two organisations is holding two sets
                    of eight indistinguishable strings. */}
                {useRecovery && (
                  <p className="mt-2 text-xs text-ink-muted leading-relaxed">
                    Use the set issued for the key you just entered — codes from
                    another account will not work here.
                  </p>
                )}
              </div>
              )}
              {offersCode && (
              <Button
                type="submit"
                className="w-full"
                size="lg"
                variant={offersPasskey ? 'secondary' : 'primary'}
                loading={loading}
              >
                Verify
              </Button>
              )}
              <button
                type="button"
                onClick={() => {
                  setPending(null)
                  setCode('')
                  setError('')
                }}
                className="w-full text-sm text-ink-muted hover:text-ink focus-ring rounded py-1"
              >
                Back
              </button>
            </form>
          ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="api-key" className="block text-sm font-medium text-ink mb-1.5">
                API key
              </label>
              <div className="relative">
                <KeyRound
                  className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-ink-faint"
                  aria-hidden="true"
                />
                <input
                  id="api-key"
                  type={show ? 'text' : 'password'}
                  value={apiKey}
                  onChange={e => setApiKey(e.target.value)}
                  placeholder="wslv_…"
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full pl-9 pr-11 py-3 rounded-xl border border-line-strong bg-surface text-ink font-mono text-sm placeholder:text-ink-faint transition-colors duration-200 focus:outline-none focus:border-brass focus:ring-4 focus:ring-brass/15"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShow(s => !s)}
                  className="absolute right-1 top-1/2 -translate-y-1/2 p-2.5 text-ink-faint hover:text-ink transition-colors focus-ring rounded-lg"
                  aria-label={show ? 'Hide API key' : 'Show API key'}
                >
                  {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <p className="mt-1.5 text-xs text-ink-faint">
                Keys start with <span className="font-mono">wslv_</span> and are shown once at creation.
              </p>
            </div>
            <Button type="submit" className="w-full" size="lg" loading={loading}>
              Sign in
            </Button>
            {passkeysOn && (
              <>
                <div className="flex items-center gap-3 text-xs text-ink-faint" aria-hidden="true">
                  <span className="h-px flex-1 bg-line" />
                  or
                  <span className="h-px flex-1 bg-line" />
                </div>
                {resume ? (
                  <>
                    <p className="text-sm text-ink-muted text-center">
                      Press Continue to open your passkey prompt.
                    </p>
                    <Button
                      type="button"
                      className="w-full"
                      size="lg"
                      disabled={loading}
                      onClick={continuePasskey}
                    >
                      <Fingerprint className="w-5 h-5" aria-hidden="true" />
                      Continue with your passkey
                    </Button>
                  </>
                ) : (
                  <Button
                    type="button"
                    variant="secondary"
                    className="w-full"
                    size="lg"
                    disabled={loading}
                    onClick={() => void passkeySignIn()}
                  >
                    <Fingerprint className="w-5 h-5" aria-hidden="true" />
                    Sign in with a passkey
                  </Button>
                )}
              </>
            )}
          </form>
          )}
    </motion.div>
  )
}
