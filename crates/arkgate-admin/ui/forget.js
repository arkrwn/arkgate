// What a tab keeps for one account, and what clears it. It imports nothing, so
// every module can register without a cycle.
/** Functions that put the state of a module back to its start when the account changes. */
export const forgetters = [];
/** Nothing of one account stays for the next one in the same tab: stored keys and module state. */
export function forgetAccount() {
  try {
    for (const key of Object.keys(sessionStorage)) if (key.startsWith("arkgate:")) sessionStorage.removeItem(key);
  } catch {
    // Storage is not available, so nothing is kept in it either.
  }
  for (const reset of forgetters) reset();
}

