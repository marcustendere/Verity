'use client';

export default function GlobalError({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <div className="alert alert-error" role="alert">
      <h1 style={{ color: 'inherit' }}>Something went wrong</h1>
      <p>This page hit an unexpected problem. Your data is safe.</p>
      <button className="btn btn-secondary" onClick={reset}>Try again</button>
    </div>
  );
}
