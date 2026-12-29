// A NODUS transaction the node answered "busy" at Confirm (web 0.1.119), and the signed bytes of a payment that is
// sent again (web 0.1.124; package W2 of docs/plans/approved/2026-12-29-wallet-node-list.md, 6.4 point 5, 9.1).
//
// Since 0.1.119 a node's RATE_LIMITED answer reaches the wallet as an Error
// marked `busy` (./client.js isNodusBusy): the node forwarded NOTHING and the
// same request may be made again. At Confirm the envelope is already signed
// and its Activity record — whose inputs hold the coins (src/adapters/
// nodus.js lockedInputs) — is already durable. Building a new envelope cannot
// help: it could not use the held coins, and a new signing gives different
// bytes (the ML-DSA-87 signature is hedged).
//
// THE SIGNED BYTES STAY IN THE MODULE. When the user has confirmed and the module sends a transaction for the first
// time it keeps a copy under its intent id (nodus-send-wasm.c nsw_kept_put: at most 64, wiped when the record is final
// and at the lock). The page never holds them and never hands them back: "Try again" and the send again of 9.1 step 6
// name only the intent id (client.resend), so only bytes that were shown for review and confirmed can go out. The record
// carries `ready: true` while the module holds its bytes; a restart empties the module and the flag.
//   - accepted          -> tracked to final as any send;
//   - busy again        -> kept, same state;
//   - any other answer  -> today's handling: 'unknown', coins held until a proof frees them (src/nodus/coin-proofs.js);
//   - record final      -> the module's copy is wiped (src/adapters/nodus.js checkNodusActivity).
import { isNodusBusy } from './client.js';
import { terminal } from '../activity.js';

export const NODUS_READY_PAYMENT_TEXT = 'The network is busy. Your payment is ready — press Try again to send it.';
export const NODUS_READY_TRANSACTION_TEXT = 'The network is busy. Your transaction is ready — press Try again to send it.';
// `kind`: the record's action (src/activity.js recordActivity); none = a
// plain transfer.
export const busyReadyText = kind => (kind ? NODUS_READY_TRANSACTION_TEXT : NODUS_READY_PAYMENT_TEXT);
export const NODUS_UNCERTAIN_NOTE = 'Broadcast outcome uncertain. Tracking the signed transaction; do not resend automatically.';
export const NODUS_SUBMITTED_NOTE = 'Broadcast submitted; awaiting confirmation.';

// After the first submission of `record`'s envelope failed with `error`:
// when the node answered busy for THIS record's envelope (the error names its intent id), mark the record ready — the
// module kept the bytes — leave it pending and return true. Otherwise change nothing and return false (the caller
// applies today's handling).
export function keepBusyEnvelope(record, error) {
  if (!record || terminal(record.status) || !isNodusBusy(error)) return false;
  if (error.intentId !== record.hash) return false;
  record.ready = true;
  record.status = 'pending';
  record.note = busyReadyText(record.kind);
  return true;
}

// Whether `row` offers "Try again" now.
export const canResubmit = row => !!row && row.ready === true && !terminal(row.status);

// Forgets the ready mark of a record that became final (included, expired, ...).
export function dropSettledEnvelope(row) {
  if (row && row.ready !== undefined && terminal(row.status)) delete row.ready;
}

// Sends the kept bytes of `record` again through `resend` (intent id -> Promise<{ accepted, message? }>, the NODUS
// client's resend over the main session) and applies the outcome to the record. Resolves { outcome, error?, message? }
// with outcome
//   'sent'     accepted: note "submitted";
//   'busy'     answered busy again: kept, status unchanged;
//   'refused'  refused or failed otherwise: 'unknown', the coins stay held;
//   'settled'  the record is already final: nothing sent;
//   'none'     the module holds no bytes for it: nothing sent.
export async function resubmitKept(record, resend) {
  if (!record || record.ready !== true) return { outcome: 'none' };
  if (terminal(record.status)) { delete record.ready; return { outcome: 'settled' }; }
  let result;
  try { result = await resend(record.hash); }
  catch (error) {
    if (isNodusBusy(error)) {
      // The record may have become final while the node was asked.
      if (terminal(record.status)) { delete record.ready; return { outcome: 'settled' }; }
      record.note = busyReadyText(record.kind);
      return { outcome: 'busy', error };
    }
    delete record.ready;
    if (!terminal(record.status)) { record.status = 'unknown'; record.note = NODUS_UNCERTAIN_NOTE; }
    return { outcome: 'refused', error };
  }
  delete record.ready;
  if (result?.accepted === true) {
    if (!terminal(record.status)) record.note = NODUS_SUBMITTED_NOTE;
    return { outcome: 'sent' };
  }
  if (!terminal(record.status)) { record.status = 'unknown'; record.note = NODUS_UNCERTAIN_NOTE; }
  return { outcome: 'refused', message: typeof result?.message === 'string' ? result.message : '' };
}
