const DAY = 86_400_000;
const SLICE = 2000;
const CLOSED_FOR = 2 * 365 * DAY; // incidents and their evidence are erased two years after they were closed
const breathe = () => new Promise(setImmediate);

/** Work the server does by itself: noticing silent machines, and erasing what has been kept long enough. */
export function createKeeper({ db, engine }) {
  let stopped = false;

  /** Erases old entries a few at a time, so that nobody has to wait for it. Entries that are evidence for an incident stay with it. */
  async function erase(now = Date.now()) {
    let erased = 0;
    // Incidents first, because their evidence is held back until they are gone.
    for (const { id } of db.all("SELECT id FROM incidents WHERE status = 'closed' AND closed_at < ? LIMIT 500", now - CLOSED_FOR)) {
      if (stopped) return erased;
      db.tx(() => {
        db.run('DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE incident_id = ?)', id);
        for (const table of ['alerts', 'notes', 'incident_things']) db.run(`DELETE FROM ${table} WHERE incident_id = ?`, id);
        db.run('DELETE FROM incidents WHERE id = ?', id);
      });
      await breathe();
    }
    for (const org of db.all('SELECT id, keep_days FROM orgs')) {
      for (let changes = SLICE; changes === SLICE && !stopped;) {
        changes = db.run(
          `DELETE FROM events WHERE id IN (SELECT e.id FROM events e WHERE e.org_id = ? AND e.received_at < ? AND NOT EXISTS (SELECT 1 FROM alert_events a WHERE a.event_id = e.id) LIMIT ?)`,
          org.id, now - org.keep_days * DAY, SLICE).changes;
        erased += changes;
        await breathe();
      }
    }
    if (!stopped) db.run('DELETE FROM usage WHERE day < ?', new Date(now - 800 * DAY).toISOString().slice(0, 10));
    return erased;
  }

  const report = (what) => (err) => console.error(new Date().toISOString(), what, err);
  const silence = setInterval(() => { try { engine.checkSilence(); } catch (err) { report('silence')(err); } }, 60_000);
  const daily = setInterval(() => erase().catch(report('erase')), 6 * 3_600_000);
  silence.unref();
  daily.unref();
  return { erase, stop() { stopped = true; clearInterval(silence); clearInterval(daily); } };
}
