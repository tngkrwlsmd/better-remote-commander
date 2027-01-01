/**
 * Trusted in-process attestation that a GUI tool result was produced under Privacy Mode with
 * ARC-style box redaction applied in the native helper BEFORE JPEG encoding.
 *
 * Only this process's GUI pipeline can brand a result object (WeakMap identity); tool output from
 * untrusted tools, JSON or copied objects can never forge it. The transport forwards the brand to
 * the privacy worker so a redacted GUI screenshot may pass while any other image block is still
 * withheld fail-closed.
 */
import type { GuiObservation } from '../runtime/gui-drivers/types.js';

export interface GuiRedactionAttestation {
  readonly trustedGui: true;
  /** True only when the helper applied (and the driver verified) privacy box redaction. */
  readonly imageRedacted: boolean;
}

const resultAttestations = new WeakMap<object, GuiRedactionAttestation>();
const issuedAttestations = new WeakSet<object>();

export function markGuiRedactedResult<T extends object>(result: T, input: { imageRedacted: boolean }): T {
  const attestation: GuiRedactionAttestation = Object.freeze({ trustedGui: true as const, imageRedacted: input.imageRedacted === true });
  issuedAttestations.add(attestation);
  resultAttestations.set(result, attestation);
  return result;
}

export function guiRedactionOf(value: unknown): GuiRedactionAttestation | undefined {
  return value && typeof value === 'object' ? resultAttestations.get(value as object) : undefined;
}

/** Re-attach the source result's attestation to a derived copy (spread copies drop WeakMap identity). */
export function preserveGuiRedaction<T extends object>(source: unknown, copy: T): T {
  const attestation = guiRedactionOf(source);
  if (attestation) resultAttestations.set(copy, attestation);
  return copy;
}

/** True only for attestations minted by `markGuiRedactedResult` in this process. */
export function isTrustedGuiRedaction(value: unknown): value is GuiRedactionAttestation {
  return !!value && typeof value === 'object' && issuedAttestations.has(value as object);
}

/**
 * Carrier from the GUI driver's observation to the tool result. A symbol property survives
 * `{ ...observation }` spreads in GuiRunner while `JSON.stringify` ignores it, so no metadata
 * leaks into the MCP payload.
 */
export const GUI_OBSERVATION_PRIVACY = Symbol('brc.guiObservationPrivacy');

export interface GuiObservationPrivacy {
  readonly trustedGui: true;
  readonly imageRedacted: boolean;
}

export function setObservationPrivacy<T extends GuiObservation>(observation: T, privacy: GuiObservationPrivacy): T {
  (observation as unknown as Record<symbol, GuiObservationPrivacy>)[GUI_OBSERVATION_PRIVACY] = privacy;
  return observation;
}

export function observationPrivacyOf(value: unknown): GuiObservationPrivacy | undefined {
  if (!value || typeof value !== 'object') return undefined;
  const privacy = (value as Record<symbol, unknown>)[GUI_OBSERVATION_PRIVACY];
  if (privacy && typeof privacy === 'object' && (privacy as GuiObservationPrivacy).trustedGui === true) {
    return privacy as GuiObservationPrivacy;
  }
  return undefined;
}
