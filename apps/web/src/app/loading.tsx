export default function Loading() {
  return (
    <div role="status" aria-live="polite" className="card">
      <span className="visually-hidden">Loading…</span>
      <div className="skeleton" style={{ width: '60%', height: 24 }} />
      <div className="skeleton" style={{ width: '90%', marginTop: 12 }} />
      <div className="skeleton" style={{ width: '80%', marginTop: 8 }} />
    </div>
  );
}
