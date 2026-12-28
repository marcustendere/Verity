'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import type { Assessment, TrustGraph } from '@verity/core';
import { ActionList, FindingsList, TransparencyPanel } from '@/components/Assessment';
import { CaseDocketCard } from '@/components/CaseDocket';
import { TrustGraphView } from '@/components/TrustGraph';
import { BackLink, ConfirmButton, ErrorState, Skeleton } from '@/components/ui';
import { api, formatDate } from '@/lib/client';

interface Data { checkId: string; createdAt: string; incidentId: string | null; inputType?: import('@verity/core').InputType; redactedInput?: string; assessment: Assessment; trustGraph: TrustGraph | null }

export default function CheckDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    setError(null);
    api<Data>(`/api/v1/assessments/${id}`).then(setData).catch(setError);
  }, [id]);
  useEffect(load, [load]);

  return (
    <div className="stack">
      <BackLink href="/checks">All checks</BackLink>
      {error ? <ErrorState error={error} onRetry={load} /> : null}
      {!data && !error && <Skeleton lines={6} />}
      {data && (
        <>
          <p className="muted small">Checked {formatDate(data.createdAt)}{data.incidentId && <> · <Link href={`/incidents/${data.incidentId}`}>linked incident</Link></>}</p>
          <CaseDocketCard a={data.assessment} checkId={data.checkId} inputType={data.inputType ?? 'text'} createdAt={data.createdAt} preview={data.redactedInput ?? null} />
          <ActionList actions={data.assessment.recommendedActions} />
          <FindingsList a={data.assessment} />
          <TransparencyPanel a={data.assessment} />
          {data.trustGraph && <TrustGraphView graph={data.trustGraph} />}
          <section className="card row">
            <Link href={`/caseworker?check=${data.checkId}`} className="btn btn-primary">Start Caseworker</Link>
            <ConfirmButton label="Delete this check" confirmLabel="Yes, delete it" onConfirm={async () => { await api(`/api/checks/${id}`, { method: 'DELETE' }); router.push('/checks'); }} />
          </section>
        </>
      )}
    </div>
  );
}
