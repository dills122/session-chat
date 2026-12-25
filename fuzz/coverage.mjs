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
