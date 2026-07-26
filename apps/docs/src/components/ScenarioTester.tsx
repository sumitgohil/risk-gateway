import React, { useMemo, useState } from 'react';

type Decision = 'allow' | 'monitor' | 'challenge' | 'block';
type SystemState = 'healthy' | 'degraded' | 'recovering';

interface ScenarioStep {
  title: string;
  timestamp: string;
  event: string;
  signals: string[];
  dependency: { name: string; state: SystemState; detail: string };
  decision: Decision;
  score: number;
  explanation: string;
  sideEffect: string;
}

interface Scenario {
  id: string;
  label: string;
  description: string;
  policy: string;
  steps: ScenarioStep[];
}

const scenarios: Scenario[] = [
  {
    id: 'credential-stuffing',
    label: 'Credential stuffing',
    description: 'Escalate repeat login failures into a block.',
    policy: 'Normal rule evaluation',
    steps: [
      {
        title: 'First failure',
        timestamp: '00:00',
        event: 'POST /login · account: riley',
        signals: ['ip.failures.1m = 1', 'ip.login_attempt.1m = 1'],
        dependency: { name: 'Redis', state: 'healthy', detail: 'Counters updated atomically.' },
        decision: 'allow',
        score: 0,
        explanation: 'Velocity rule has not reached its threshold.',
        sideEffect: 'Decision event queued for analytics.',
      },
      {
        title: 'Velocity climbs',
        timestamp: '00:37',
        event: 'POST /login · account: riley',
        signals: ['ip.failures.1m = 5', 'ip.login_attempt.1m = 11'],
        dependency: {
          name: 'Redis',
          state: 'healthy',
          detail: 'Sliding window contains eleven attempts.',
        },
        decision: 'challenge',
        score: 55,
        explanation:
          'The login velocity rule matches and raises the score above the challenge threshold.',
        sideEffect: 'Decision event queued for analytics.',
      },
      {
        title: 'Automated client confirmed',
        timestamp: '00:43',
        event: 'POST /login · account: riley',
        signals: ['ip.failures.1m = 6', 'payload.userAgent = curl/8.0'],
        dependency: { name: 'Redis', state: 'healthy', detail: 'Feature lookup completed.' },
        decision: 'block',
        score: 90,
        explanation: 'Velocity and command-line client rules match together.',
        sideEffect: 'Blocked-decision webhook queued.',
      },
    ],
  },
  {
    id: 'redis-fail-open',
    label: 'Redis outage · fail open',
    description: 'See the middle-of-flow degradation policy.',
    policy: 'Redis failure policy: fail_open',
    steps: [
      {
        title: 'Normal evaluation',
        timestamp: '00:00',
        event: 'POST /login · account: kay',
        signals: ['ip.login_attempt.1m = 3'],
        dependency: {
          name: 'Redis',
          state: 'healthy',
          detail: 'Counter read and increment succeeded.',
        },
        decision: 'allow',
        score: 0,
        explanation: 'No rule matches while Redis is available.',
        sideEffect: 'Decision event queued for analytics.',
      },
      {
        title: 'Redis becomes unavailable',
        timestamp: '00:09',
        event: 'POST /login · account: kay',
        signals: ['feature collection unavailable'],
        dependency: {
          name: 'Redis',
          state: 'degraded',
          detail: 'Timeout opens the dependency circuit.',
        },
        decision: 'monitor',
        score: 0,
        explanation:
          'The tenant permits traffic when risk signals cannot be collected. The decision is marked degraded.',
        sideEffect: 'Degraded-decision webhook and metric emitted.',
      },
      {
        title: 'Redis recovers',
        timestamp: '00:41',
        event: 'POST /login · account: kay',
        signals: ['ip.login_attempt.1m = 4'],
        dependency: {
          name: 'Redis',
          state: 'recovering',
          detail: 'A successful probe closes the circuit.',
        },
        decision: 'allow',
        score: 0,
        explanation: 'Feature collection resumes and evaluation returns to normal.',
        sideEffect: 'Recovery visible in dependency metrics.',
      },
    ],
  },
  {
    id: 'redis-fail-closed',
    label: 'Redis outage · fail closed',
    description: 'Apply a stricter tenant degradation policy.',
    policy: 'Redis failure policy: fail_closed',
    steps: [
      {
        title: 'Normal evaluation',
        timestamp: '00:00',
        event: 'POST /payment · account: ava',
        signals: ['ip.login_attempt.1m = 1'],
        dependency: { name: 'Redis', state: 'healthy', detail: 'Feature lookup completed.' },
        decision: 'allow',
        score: 0,
        explanation: 'No rules match.',
        sideEffect: 'Decision event queued for analytics.',
      },
      {
        title: 'Redis becomes unavailable',
        timestamp: '00:12',
        event: 'POST /payment · account: ava',
        signals: ['feature collection unavailable'],
        dependency: { name: 'Redis', state: 'degraded', detail: 'Retry budget is exhausted.' },
        decision: 'block',
        score: 100,
        explanation:
          'The tenant blocks when real-time risk signals cannot be collected. The decision is marked degraded.',
        sideEffect: 'Blocked-decision webhook and metric emitted.',
      },
    ],
  },
  {
    id: 'replay',
    label: 'Request replay',
    description: 'Show a duplicate request ID being rejected.',
    policy: 'Replay prevention enabled',
    steps: [
      {
        title: 'Original request',
        timestamp: '00:00',
        event: 'POST /transfer · request: req_17',
        signals: ['replayed = false'],
        dependency: { name: 'Redis', state: 'healthy', detail: 'SET NX PX stores the request ID.' },
        decision: 'allow',
        score: 0,
        explanation: 'This request ID has not been seen in the replay window.',
        sideEffect: 'Decision event queued for analytics.',
      },
      {
        title: 'Duplicate arrives',
        timestamp: '00:03',
        event: 'POST /transfer · request: req_17',
        signals: ['replayed = true'],
        dependency: {
          name: 'Redis',
          state: 'healthy',
          detail: 'SET NX reports an existing request ID.',
        },
        decision: 'block',
        score: 100,
        explanation: 'The replay rule is an explicit block action.',
        sideEffect: 'Blocked-decision webhook queued.',
      },
    ],
  },
];

function DecisionPill({ decision }: { decision: Decision }) {
  const styles: Record<Decision, { background: string; color: string }> = {
    allow: { background: '#d1fae5', color: '#065f46' },
    monitor: { background: '#dbeafe', color: '#1d4ed8' },
    challenge: { background: '#fef3c7', color: '#92400e' },
    block: { background: '#fee2e2', color: '#991b1b' },
  };
  return (
    <span
      style={{
        ...styles[decision],
        borderRadius: 999,
        fontSize: '.8rem',
        fontWeight: 800,
        padding: '.35rem .7rem',
        textTransform: 'capitalize',
      }}
    >
      {decision}
    </span>
  );
}

export function ScenarioTester() {
  const [scenarioId, setScenarioId] = useState(scenarios[0]!.id);
  const [stepIndex, setStepIndex] = useState(0);
  const scenario = useMemo(
    () => scenarios.find((item) => item.id === scenarioId) ?? scenarios[0]!,
    [scenarioId],
  );
  const step = scenario.steps[stepIndex]!;

  const selectScenario = (id: string) => {
    setScenarioId(id);
    setStepIndex(0);
  };
  return (
    <section className="scenario-lab">
      <style>{`
        .scenario-lab { --scenario-text: #172033; --scenario-heading: #111827; --scenario-muted: #64748b; --scenario-accent: #0f766e; --scenario-surface: #fff; --scenario-surface-muted: #f8fafc; --scenario-surface-active: #ecfdf5; --scenario-border: #e2e8f0; --scenario-border-active: #99f6e4; --scenario-code: #0f172a; --scenario-shadow: rgba(15, 23, 42, .06); --scenario-button: #172033; --scenario-button-text: #fff; color: var(--scenario-text); margin: 1.5rem auto 3rem; max-width: 1400px; }
        :root[data-theme='dark'] .scenario-lab { --scenario-text: #e5e7eb; --scenario-heading: #f8fafc; --scenario-muted: #a5b4c9; --scenario-accent: #5eead4; --scenario-surface: #1e293b; --scenario-surface-muted: #0f172a; --scenario-surface-active: #134e4a; --scenario-border: #334155; --scenario-border-active: #2dd4bf; --scenario-code: #e2e8f0; --scenario-shadow: rgba(0, 0, 0, .24); --scenario-button: #e2e8f0; --scenario-button-text: #0f172a; }
        .scenario-lab * { box-sizing: border-box; }
        .scenario-hero { align-items: end; display: flex; justify-content: space-between; gap: 1.5rem; margin-bottom: 1.5rem; }
        .scenario-eyebrow { color: var(--scenario-accent); font-size: .75rem; font-weight: 800; letter-spacing: .1em; text-transform: uppercase; }
        .scenario-title { color: var(--scenario-heading); font-size: clamp(2rem, 5vw, 3.5rem); letter-spacing: -.05em; line-height: 1; margin: .5rem 0 .75rem; }
        .scenario-copy { color: var(--scenario-muted); line-height: 1.6; margin: 0; max-width: 720px; }
        .scenario-link { color: var(--scenario-accent); font-weight: 700; text-decoration: none; white-space: nowrap; }
        .scenario-grid { display: grid; gap: 1rem; grid-template-columns: 280px minmax(0, 1fr); }
        .scenario-panel { background: var(--scenario-surface); border: 1px solid var(--scenario-border); border-radius: 18px; box-shadow: 0 10px 30px var(--scenario-shadow); padding: 1.15rem; }
        .scenario-panel h2, .scenario-panel h3 { font-size: .95rem; margin: 0 0 .8rem; }
        .scenario-choice { background: transparent; border: 1px solid transparent; border-radius: 12px; cursor: pointer; display: block; margin-bottom: .35rem; padding: .75rem; text-align: left; width: 100%; }
        .scenario-choice:hover, .scenario-choice[data-active='true'] { background: var(--scenario-surface-active); border-color: var(--scenario-border-active); }
        .scenario-choice strong { color: var(--scenario-text); display: block; margin-bottom: .2rem; } .scenario-choice small { color: var(--scenario-muted); line-height: 1.35; }
        .scenario-policy { background: var(--scenario-surface-muted); border-radius: 999px; color: var(--scenario-muted); display: inline-block; font-size: .75rem; font-weight: 700; margin-bottom: 1.1rem; padding: .35rem .7rem; }
        .scenario-timeline { display: grid; gap: .5rem; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin-bottom: 1rem; }
        .scenario-step { background: var(--scenario-surface-muted); border: 1px solid var(--scenario-border); border-radius: 12px; color: var(--scenario-text); cursor: pointer; padding: .75rem; text-align: left; }
        .scenario-step[data-active='true'] { background: var(--scenario-surface-active); border-color: var(--scenario-border-active); box-shadow: 0 0 0 3px color-mix(in srgb, var(--scenario-accent) 15%, transparent); }
        .scenario-step time { color: var(--scenario-accent); display: block; font-size: .72rem; font-weight: 800; margin-bottom: .2rem; } .scenario-step span { color: var(--scenario-text); font-size: .82rem; font-weight: 700; }
        .scenario-detail { border-top: 1px solid var(--scenario-border); display: grid; gap: 1rem; grid-template-columns: 1.1fr .9fr; padding-top: 1.1rem; }
        .scenario-card { background: var(--scenario-surface-muted); border-radius: 14px; padding: 1rem; } .scenario-label { color: var(--scenario-muted); font-size: .7rem; font-weight: 800; letter-spacing: .07em; margin: 0 0 .35rem; text-transform: uppercase; }
        .scenario-card p { margin: 0; } .scenario-event { color: var(--scenario-code); font: .85rem/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
        .scenario-signals { display: flex; flex-wrap: wrap; gap: .45rem; margin-top: .8rem; } .scenario-signals span { background: var(--scenario-border); border-radius: 6px; color: var(--scenario-code); font: .73rem ui-monospace, SFMono-Regular, Menlo, monospace; padding: .3rem .45rem; }
        .dependency { border-left: 4px solid #10b981; } .dependency[data-state='degraded'] { border-color: #ef4444; } .dependency[data-state='recovering'] { border-color: #f59e0b; }
        .scenario-actions { align-items: center; display: flex; justify-content: space-between; margin-top: 1rem; } .scenario-button { background: var(--scenario-button); border: 0; border-radius: 8px; color: var(--scenario-button-text); cursor: pointer; font-weight: 700; padding: .55rem .8rem; } .scenario-button:disabled { cursor: not-allowed; opacity: .4; }
        .scenario-note { color: var(--scenario-muted); font-size: .8rem; line-height: 1.5; margin: 1rem 0 0; }
        @media (max-width: 760px) { .scenario-hero, .scenario-grid, .scenario-detail { display: block; } .scenario-link { display: inline-block; margin-top: 1rem; } .scenario-panel { margin-bottom: .85rem; } .scenario-detail > * { margin-bottom: .85rem; } }
      `}</style>
      <header className="scenario-hero">
        <div>
          <div className="scenario-eyebrow">Interactive lab</div>
          <h1 className="scenario-title">Scenario tester</h1>
          <p className="scenario-copy">
            Walk through deterministic event sequences, inspect the decision at every step, and see
            how dependency policy changes the outcome. This is a browser-only teaching tool; it does
            not call or change a running service.
          </p>
        </div>
        <a className="scenario-link" href="../playground/">
          Open the rule playground →
        </a>
      </header>
      <div className="scenario-grid">
        <aside className="scenario-panel">
          <h2>Scenarios</h2>
          {scenarios.map((item) => (
            <button
              className="scenario-choice"
              data-active={item.id === scenario.id}
              key={item.id}
              onClick={() => selectScenario(item.id)}
              type="button"
            >
              <strong>{item.label}</strong>
              <small>{item.description}</small>
            </button>
          ))}
        </aside>
        <div className="scenario-panel">
          <span className="scenario-policy">{scenario.policy}</span>
          <div className="scenario-timeline">
            {scenario.steps.map((item, index) => (
              <button
                className="scenario-step"
                data-active={index === stepIndex}
                key={`${item.timestamp}-${item.title}`}
                onClick={() => setStepIndex(index)}
                type="button"
              >
                <time>{item.timestamp}</time>
                <span>{item.title}</span>
              </button>
            ))}
          </div>
          <div className="scenario-detail">
            <div>
              <div className="scenario-card">
                <p className="scenario-label">Incoming event</p>
                <p className="scenario-event">{step.event}</p>
                <div className="scenario-signals">
                  {step.signals.map((signal) => (
                    <span key={signal}>{signal}</span>
                  ))}
                </div>
              </div>
              <div className="scenario-card" style={{ marginTop: '1rem' }}>
                <p className="scenario-label">Why this happened</p>
                <p>{step.explanation}</p>
              </div>
            </div>
            <div>
              <div className="scenario-card dependency" data-state={step.dependency.state}>
                <p className="scenario-label">
                  {step.dependency.name} · {step.dependency.state}
                </p>
                <p>{step.dependency.detail}</p>
              </div>
              <div className="scenario-card" style={{ marginTop: '1rem' }}>
                <p className="scenario-label">Decision</p>
                <div
                  style={{
                    alignItems: 'center',
                    display: 'flex',
                    justifyContent: 'space-between',
                    gap: '.75rem',
                  }}
                >
                  <DecisionPill decision={step.decision} />
                  <strong style={{ fontSize: '1.45rem' }}>
                    {step.score}
                    <span style={{ color: 'var(--scenario-muted)', fontSize: '.8rem' }}>/100</span>
                  </strong>
                </div>
                <p className="scenario-note">Side effect: {step.sideEffect}</p>
              </div>
            </div>
          </div>
          <div className="scenario-actions">
            <button
              className="scenario-button"
              disabled={stepIndex === 0}
              onClick={() => setStepIndex((current) => current - 1)}
              type="button"
            >
              ← Previous
            </button>
            <span style={{ color: 'var(--scenario-muted)', fontSize: '.8rem' }}>
              Step {stepIndex + 1} of {scenario.steps.length}
            </span>
            <button
              className="scenario-button"
              disabled={stepIndex === scenario.steps.length - 1}
              onClick={() => setStepIndex((current) => current + 1)}
              type="button"
            >
              Next →
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
