import Link from 'next/link';

export default function NotFound() {
  return (
    <div className="card empty">
      <span className="emoji" aria-hidden>🧭</span>
      <h1>Page not found</h1>
      <p>That page doesn&apos;t exist or you don&apos;t have access to it.</p>
      <Link href="/" className="btn btn-primary">Go home</Link>
    </div>
  );
}
