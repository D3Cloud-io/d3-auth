import { Alert, Badge, Button, DataList, DataListRow, FormActions, FormField, Input, Section, Stack } from '@d3cloud/ui';
import { KeyRound } from 'lucide-react';
import { useState } from 'react';
import { api, ApiError } from '../api';
import { Confirm } from '../shared/Confirm';
import { icon } from '../shared/icons';
import { messageOf, useLoad } from '../shared/load';
import { useStepUp } from '../shared/StepUp';
import { CopyValue } from './connection';

// Registration keys (AUTH-ADR-011), a section of Settings. A key registers apps from a manifest
// without the console, for deploy scripts and coding agents, on the hosts it lists and nothing
// else. Making or revoking one asks for fresh proof, and the token is shown once, here.

interface RegistrationKey {
  id: string;
  name: string;
  lookup: string;
  allowedHosts: string[];
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdBy: string | null;
  apps: number;
}

interface Made {
  key: RegistrationKey;
  token: string;
  issuer: string;
  api: string;
}

const when = (iso: string | null): string => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');

function state(key: RegistrationKey): 'revoked' | 'expired' | 'live' {
  if (key.revokedAt) return 'revoked';
  if (key.expiresAt && new Date(key.expiresAt) <= new Date()) return 'expired';
  return 'live';
}

function Created({ made }: { made: Made }) {
  return (
    <Alert tone="warning" dynamic title="This is the only time the key is shown">
      <Stack gap="12">
        <p>Copy it now, to wherever the tool that registers apps reads it from. Nothing here can show it again — if it is lost, revoke it and make another.</p>
        <CopyValue label="Registration key" value={made.token} />
        <CopyValue label="Registration API" value={made.api} />
        <p>
          Register or update an app by sending its manifest: <code>PUT {made.api}/apps/&lt;client_id&gt;</code> with{' '}
          <code>Authorization: Bearer &lt;key&gt;</code>. The first send answers with the client secret.
        </p>
      </Stack>
    </Alert>
  );
}

export function RegistrationKeys() {
  const { state: load, reload, retry } = useLoad(() => api.get<{ keys: RegistrationKey[]; api: string }>('/api/admin/registration-keys'));
  const { ask, prompt } = useStepUp();
  const [name, setName] = useState('');
  const [hosts, setHosts] = useState('');
  const [days, setDays] = useState('');
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<Made | undefined>();
  const [problem, setProblem] = useState<string | undefined>();

  async function create() {
    setBusy(true);
    setProblem(undefined);
    setMade(undefined);
    const body = {
      name,
      allowedHosts: hosts
        .split(/[\s,]+/)
        .map((value) => value.trim())
        .filter(Boolean),
      ...(days.trim() ? { expiresInDays: Number(days) } : {}),
    };
    try {
      const answer = await api.post<Made>('/api/admin/registration-keys', body);
      setMade(answer);
      setName('');
      setHosts('');
      setDays('');
      reload();
    } catch (err) {
      if (ask(err, 'making a registration key', () => void create())) return;
      const problems = err instanceof ApiError && Array.isArray(err.body.problems) ? (err.body.problems as { message: string }[]) : [];
      setProblem(problems.length > 0 ? problems.map((one) => one.message).join(' ') : messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(key: RegistrationKey) {
    try {
      await api.post(`/api/admin/registration-keys/${encodeURIComponent(key.id)}/revoke`, {});
      reload();
    } catch (err) {
      if (!ask(err, `revoking the key “${key.name}”`, () => void revoke(key))) throw err;
    }
  }

  return (
    <Section
      title="Registration keys"
      description="Let a deploy script or coding agent register apps without the console. A key can only register web apps on the hosts you list, update the apps keys registered, and give them a new secret. It cannot touch people, groups, access or settings, and you are emailed every time one is used."
    >
      {made ? <Created made={made} /> : null}
      {problem ? (
        <Alert tone="danger" dynamic title="No key was made">
          {problem}
        </Alert>
      ) : null}

      {load.status === 'failed' ? (
        <Alert tone="danger" title="The keys did not load">
          {load.message}{' '}
          <Button size="sm" variant="ghost" onClick={retry}>
            Try again
          </Button>
        </Alert>
      ) : load.status === 'ready' && load.data.keys.length > 0 ? (
        <DataList aria-label="Registration keys">
          {load.data.keys.map((key) => {
            const status = state(key);
            return (
              <DataListRow
                key={key.id}
                truncate={false}
                leading={icon(KeyRound, 20)}
                title={key.name}
                description={`${key.allowedHosts.join(', ')} · ${String(key.apps)} app${key.apps === 1 ? '' : 's'} · made ${when(key.createdAt)} · last used ${when(key.lastUsedAt)}${
                  key.expiresAt && status === 'live' ? ` · expires ${when(key.expiresAt)}` : ''
                } · d3ak_${key.lookup}_…`}
                meta={status === 'live' ? null : <Badge size="sm">{status}</Badge>}
                actions={
                  status === 'live' ? (
                    <Confirm
                      trigger={
                        <Button size="sm" variant="danger-ghost">
                          Revoke
                        </Button>
                      }
                      title={`Revoke “${key.name}”?`}
                      description="It stops working at once. Apps it registered keep working and stay registered; a new key can update them."
                      confirm="Revoke the key"
                      cancel="Keep it"
                      onConfirm={() => revoke(key)}
                    />
                  ) : null
                }
              />
            );
          })}
        </DataList>
      ) : null}

      <Stack
        as="form"
        gap="16"
        aria-label="New registration key"
        onSubmit={(event) => {
          event.preventDefault();
          void create();
        }}
      >
        <FormField label="Name" help="Who or what will hold it, so the alert emails make sense. Like “Claude Code on my Mac”.">
          <Input
            name="keyName"
            maxLength={80}
            value={name}
            onChange={(event) => {
              setName(event.target.value);
            }}
          />
        </FormField>
        <FormField
          label="Hosts it may register apps on"
          help="Exact hosts, or *. and a domain for any address under it. Separated by commas or spaces. Every address in a manifest must be on one."
        >
          <Input
            name="allowedHosts"
            spellCheck={false}
            placeholder="*.example.com, *.apps.example.org"
            value={hosts}
            onChange={(event) => {
              setHosts(event.target.value);
            }}
          />
        </FormField>
        <FormField label="Expires after" width="xs" optional help="1 to 365 days. Leave it empty for a key that lasts until you revoke it.">
          <Input
            name="expiresInDays"
            type="number"
            inputMode="numeric"
            min={1}
            max={365}
            trailing="days"
            value={days}
            onChange={(event) => {
              setDays(event.target.value);
            }}
          />
        </FormField>
        <FormActions>
          <Button type="submit" loading={busy}>
            Make a registration key
          </Button>
        </FormActions>
      </Stack>
      {prompt}
    </Section>
  );
}
