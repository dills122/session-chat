// libFuzzer's merge control file has one COV record per retained input.
// Ignore FT (features, including hit frequencies), filenames and payloads.
export function counters(control, units) {
  const ids = new Set();
  let records = 0;
  for (const line of control.split(/\r?\n/)) {
    if (!line.startsWith('COV ')) continue;
    const [, index, ...hits] = line.trim().split(/\s+/);
    if (index !== String(records) || hits.some(id => !/^\d+$/.test(id))) {
      throw new Error('invalid coverage record');
    }
    records++;
    for (const id of hits) ids.add(id);
  }
  if (records !== units || !ids.size) throw new Error('incomplete coverage replay');
  return ids;
}

export function compare(seeded, empty) {
  const shared = seeded.intersection(empty).size;
  return { shared, seededOnly: seeded.size - shared, emptyOnly: empty.size - shared };
}

export function replayOverlap(output, label) {
  const line = output.split(/\r?\n/).find(row => row.startsWith('shared_' + label + '='));
  const delta = line?.match(/^shared_\w+=(\d+) seeded_only=(\d+) empty_only=(\d+)$/);
  if (!delta) throw new Error('missing replay comparison');
  return { shared: Number(delta[1]), seededOnly: Number(delta[2]), emptyOnly: Number(delta[3]) };
}
