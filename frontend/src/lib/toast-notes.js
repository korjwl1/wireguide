/**
 * One toast text for several notes collected during a single action (the
 * toast has one slot, so separate toasts would replace each other). Empty
 * notes are dropped; returns '' when nothing is left.
 */
export function joinNotes(notes) {
  return (notes || []).filter(Boolean).join('\n');
}
