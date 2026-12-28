const PATHS: Record<string, string> = {
  home: 'M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',
  cases: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  scan: 'M10.5 4a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13zm0 2a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zm5.3 9.9 4.4 4.4-1.4 1.4-4.4-4.4z',
  rescue: 'M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18zm0 5a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM7.1 5.7l2.2 2.2m5.4 8.2 2.2 2.2m0-12.6-2.2 2.2M9.3 16.1l-2.2 2.2',
  more: 'M4 6h16v2H4zm0 5h16v2H4zm0 5h16v2H4z',
  shield: 'M12 3 4 6v5c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6z',
  inbox: 'M4 5h16l1 9v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5zm1.8 2-.7 6H9a3 3 0 0 0 6 0h3.9l-.7-6z',
  family: 'M8 11a3 3 0 1 1 0-6 3 3 0 0 1 0 6zm8 0a3 3 0 1 1 0-6 3 3 0 0 1 0 6zM2 19c0-3 2.7-5 6-5s6 2 6 5zm12.5 0c0-1.6-.6-3-1.6-4 1-.6 2-.9 3.1-.9 3.3 0 6 2 6 4.9z',
  compass: 'M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18zm3.5 5.5-5 2-2 5 5-2z',
  lock: 'M7 10V8a5 5 0 0 1 10 0v2h1a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1zm2 0h6V8a3 3 0 0 0-6 0z',
  radar: 'M12 3a9 9 0 1 1-9 9h2a7 7 0 1 0 7-7zm0 4a5 5 0 1 1-5 5h2a3 3 0 1 0 3-3zm0 3a2 2 0 1 1 0 4 2 2 0 0 1 0-4z',
};

export function Icon({ name, size = 22 }: { name: keyof typeof PATHS | string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false" fill="currentColor" style={{ display: 'block' }}>
      <path d={PATHS[name] ?? PATHS.shield} fillRule="evenodd" stroke={name === 'rescue' ? 'currentColor' : undefined} strokeWidth={name === 'rescue' ? 1.6 : undefined} />
    </svg>
  );
}
