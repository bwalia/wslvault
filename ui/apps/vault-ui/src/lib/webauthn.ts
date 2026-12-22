/**
 * Passkeys (WebAuthn) in the browser.
 *
 * identity-service speaks WebAuthn's JSON form: every binary field (challenge,
 * user id, credential ids, the authenticator's answers) is base64url without
 * padding. `navigator.credentials` wants ArrayBuffers in and hands
 * ArrayBuffers back, so this converts both ways and nothing else. The options
 * object is passed through otherwise untouched: the server decides what to
 * ask for (user verification, discoverable credentials), not this file.
 *
 * Only the fields WebAuthn defines as binary are converted. Extensions are
 * passed as sent; the server asks for none that carry binary values.
 */

import { ApiError } from '@/lib/fetcher'
import { safeStorage } from '@/lib/safe'

type Json = Record<string, unknown>

export function base64urlToBuffer(value: string): ArrayBuffer {
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

export function bufferToBase64url(value: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    value instanceof ArrayBuffer
      ? new Uint8Array(value)
      : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Whether this browser can use passkeys at all. */
export function passkeysSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential === 'function' &&
    typeof navigator.credentials?.create === 'function'
  )
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined
  return list.map(d => {
    const item = d as Json
    return { ...item, id: base64urlToBuffer(String(item.id)) } as PublicKeyCredentialDescriptor
  })
}

/** The server's `{publicKey: …}` for registration, ready for `credentials.create`. */
function creationOptions(options: unknown): PublicKeyCredentialCreationOptions {
  const pk = (options as { publicKey?: Json })?.publicKey
  if (!pk || typeof pk.challenge !== 'string') {
    throw new Error('The server sent no passkey options.')
  }
  const user = pk.user as Json
  return {
    ...pk,
    challenge: base64urlToBuffer(pk.challenge),
    user: { ...user, id: base64urlToBuffer(String(user.id)) },
    excludeCredentials: descriptors(pk.excludeCredentials),
  } as unknown as PublicKeyCredentialCreationOptions
}

/** The server's `{publicKey: …}` for a sign-in, ready for `credentials.get`. */
function requestOptions(options: unknown): PublicKeyCredentialRequestOptions {
  const pk = (options as { publicKey?: Json })?.publicKey
  if (!pk || typeof pk.challenge !== 'string') {
    throw new Error('The server sent no passkey options.')
  }
  return {
    ...pk,
    challenge: base64urlToBuffer(pk.challenge),
    allowCredentials: descriptors(pk.allowCredentials),
  } as unknown as PublicKeyCredentialRequestOptions
}

/** The server's refusals that a person can act on, by `code`. */
const REFUSALS: Record<string, string> = {
  passkey_not_accepted: 'That passkey was not accepted.',
  passkey_needs_api_key:
    'This key has administrator rights, so a passkey alone cannot sign it in. Enter the API key, then confirm with your passkey.',
  passkey_revoked:
    'This passkey looks copied, so the vault has turned it off. Sign in with your API key and another passkey or your authenticator app.',
  passkeys_disabled:
    'This key signs in with a passkey, and passkeys are turned off on this vault. Ask an administrator.',
  challenge_expired: 'That took too long. Try again.',
  busy: 'The vault is busy. Try again in a moment.',
  unavailable: 'Passkeys are unavailable right now. Try again shortly.',
}

/**
 * What a failed ceremony means to the person, or null when they cancelled.
 *
 * The browser reports a dismissed prompt, a timeout and "no passkey for this
 * site on this device" all as `NotAllowedError`, on purpose, so a page cannot
 * probe which accounts a device holds. None of them is worth an alarm.
 */
export function ceremonyError(err: unknown): string | null {
  if (err instanceof ApiError && err.code && REFUSALS[err.code]) return REFUSALS[err.code]
  if (err instanceof DOMException) {
    switch (err.name) {
      case 'NotAllowedError':
      case 'AbortError':
        return null
      case 'InvalidStateError':
        return 'This device already holds a passkey for this key.'
      case 'SecurityError':
        return 'Passkeys are not available on this address. Open the vault at its usual address and try again.'
      case 'NotSupportedError':
        return 'This device cannot create a passkey of the kind the vault needs.'
    }
  }
  return err instanceof Error ? err.message : 'The passkey could not be used.'
}

/**
 * Set once this browser has signed in here with a passkey alone, or added
 * one: the sign-in page then opens the passkey prompt by itself, as an Apple
 * or Google sign-in does. A marker only, no credential.
 */
const DEVICE_KEY = 'wslv.passkeyDevice'
/** Set in this tab by a sign-out or a dismissed prompt: the prompt does not
 *  open by itself again until the tab is closed. */
const QUIET_KEY = 'wslv.passkeyQuiet'

export function passkeyDevice(): boolean {
  return safeStorage.get(DEVICE_KEY) === '1'
}

export function rememberPasskeyDevice(): void {
  safeStorage.set(DEVICE_KEY, '1')
}

export function forgetPasskeyDevice(): void {
  safeStorage.remove(DEVICE_KEY)
}

/** Whether to keep the prompt shut in this tab. Storage that cannot be read
 *  counts as yes: a prompt nobody asked for is the worse mistake. */
export function promptQuiet(): boolean {
  try {
    return window.sessionStorage.getItem(QUIET_KEY) === '1'
  } catch {
    return true
  }
}

export function quietPrompt(): void {
  try {
    window.sessionStorage.setItem(QUIET_KEY, '1')
  } catch {
    // Storage blocked: `promptQuiet` already answers yes.
  }
}

/** Undo `quietPrompt`: for a sign-out whose point is to sign straight back in. */
export function allowPrompt(): void {
  try {
    window.sessionStorage.removeItem(QUIET_KEY)
  } catch {
    // Storage blocked: the prompt stays shut, and the button still works.
  }
}

/** How soon a refusal must come to mean the browser showed no prompt at all:
 *  a person takes longer than this to dismiss one. */
const UNSHOWN_MS = 800

function unshown(err: unknown, began: number): boolean {
  return (
    err instanceof DOMException &&
    err.name === 'NotAllowedError' &&
    performance.now() - began < UNSHOWN_MS
  )
}

/**
 * The browser would not open its passkey prompt. Safari opens one only from a
 * click, and the request to the vault before it can use the click up: the
 * browser then refuses at once, showing nothing. `resume` runs the ceremony
 * again, prompt first, and must be called straight from the next click, with
 * nothing awaited before it.
 */
export class TapAgain extends Error {
  constructor(readonly resume: () => Promise<void>) {
    super('Press Continue to open the passkey prompt.')
    this.name = 'TapAgain'
  }
}

/**
 * Run a ceremony that opens the browser's passkey prompt after a request to
 * the vault. Its first step must be the prompt (`createPasskey` or
 * `signWithPasskey`), so that `TapAgain.resume` opens it inside the click.
 * The server's challenge is not spent until the ceremony's answer reaches it,
 * so resuming within its lifetime needs no new request.
 */
export async function afterRequest(ceremony: () => Promise<void>): Promise<void> {
  const began = performance.now()
  try {
    await ceremony()
  } catch (err) {
    if (!unshown(err, began)) throw err
    throw new TapAgain(async () => {
      const again = performance.now()
      try {
        await ceremony()
      } catch (retry) {
        if (unshown(retry, again)) {
          throw new Error(
            'This browser did not open its passkey prompt. Check that passkeys are allowed for this site, then try again.',
          )
        }
        throw retry
      }
    })
  }
}

/** Create a passkey from the server's options; returns the JSON to send back. */
export async function createPasskey(options: unknown): Promise<Json> {
  const cred = (await navigator.credentials.create({
    publicKey: creationOptions(options),
  })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was created.')
  const response = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bufferToBase64url(response.attestationObject),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      transports:
        typeof response.getTransports === 'function' ? response.getTransports() : undefined,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  }
}

/** Sign the server's challenge with a passkey; returns the JSON to send back. */
export async function signWithPasskey(options: unknown): Promise<Json> {
  const cred = (await navigator.credentials.get({
    publicKey: requestOptions(options),
  })) as PublicKeyCredential | null
  if (!cred) throw new Error('No passkey was used.')
  const response = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: bufferToBase64url(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufferToBase64url(response.authenticatorData),
      clientDataJSON: bufferToBase64url(response.clientDataJSON),
      signature: bufferToBase64url(response.signature),
      userHandle: response.userHandle ? bufferToBase64url(response.userHandle) : null,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  }
}
