import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

type Session = { tenantId: string; baseUrl: string; apiKey: string };
const sessionKey = 'risk-gateway-admin-session';
const load = (): Session | undefined => {
  try {
    return JSON.parse(sessionStorage.getItem(sessionKey) ?? '');
  } catch {
    return undefined;
  }
};

function Login({ onLogin }: { onLogin: (s: Session) => void }) {
  const [form, setForm] = useState<Session>({ tenantId: '', baseUrl: '', apiKey: '' });
  return (
    <main className="login">
      <h1>Risk Gateway</h1>
      <p>Internal operations console</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          sessionStorage.setItem(sessionKey, JSON.stringify(form));
          onLogin(form);
        }}
      >
        {(['tenantId', 'baseUrl', 'apiKey'] as const).map((k) => (
          <label key={k}>
            {k === 'apiKey' ? 'API key' : k === 'baseUrl' ? 'API base URL' : 'Tenant ID'}
            <input
              required
              type={k === 'apiKey' ? 'password' : 'text'}
              value={form[k]}
              onChange={(e) => setForm({ ...form, [k]: e.target.value })}
            />
          </label>
        ))}
        <button>Sign in</button>
      </form>
    </main>
  );
}
function App() {
  const [session, setSession] = useState<Session | undefined>(load());
  const [view, setView] = useState('decisions');
  const [data, setData] = useState<unknown>();
  const [state, setState] = useState('');
  useEffect(() => {
    if (!session) return;
    const paths: Record<string, string> = {
      decisions: 'decisions?limit=50',
      analytics: 'analytics/summary',
      reviews: 'review-queue',
      rollout: 'rule-rollout',
      deliveries: 'webhook-deliveries',
      keys: 'api-keys',
    };
    setState('loading');
    fetch(
      `${session.baseUrl.replace(/\/$/, '')}/v1/tenants/${encodeURIComponent(session.tenantId)}/${paths[view]}`,
      { headers: { 'x-api-key': session.apiKey } },
    )
      .then(async (r) => {
        if (r.status === 401 || r.status === 403) throw new Error('unauthorized');
        if (!r.ok) throw new Error('api_failure');
        return r.json();
      })
      .then((v) => {
        setData(v);
        setState('');
      })
      .catch((e) => {
        setData(undefined);
        setState(e.message);
      });
  }, [session, view]);
  if (!session) return <Login onLogin={setSession} />;
  const menu: Array<[string, string]> = [
    ['decisions', 'Decision search'],
    ['analytics', 'Analytics'],
    ['reviews', 'Review queue'],
    ['rollout', 'Rollout status'],
    ['deliveries', 'Webhook deliveries'],
    ['keys', 'API keys'],
  ];
  return (
    <main>
      <header>
        <h1>Risk Gateway</h1>
        <button
          onClick={() => {
            sessionStorage.removeItem(sessionKey);
            setSession(undefined);
          }}
        >
          Sign out
        </button>
      </header>
      <nav>
        {menu.map(([id, label]) => (
          <button className={view === id ? 'active' : ''} onClick={() => setView(id)} key={id}>
            {label}
          </button>
        ))}
      </nav>
      <section>
        <h2>{menu.find((x) => x[0] === view)?.[1]}</h2>
        {state === 'loading' && <p>Loading…</p>}
        {state === 'unauthorized' && (
          <p className="error">Unauthorized — verify the session credentials.</p>
        )}
        {state === 'api_failure' && (
          <p className="error">The API request failed. Try again shortly.</p>
        )}
        {!state && <pre>{JSON.stringify(data, null, 2)}</pre>}
      </section>
    </main>
  );
}
createRoot(document.getElementById('root')!).render(<App />);
