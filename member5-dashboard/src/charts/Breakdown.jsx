import { Reveal } from '../components/ui.jsx';

// A share-of-total bar with a legend underneath: one coloured segment per key.
// Used for attack types, severity, how incidents were detected, and Wazuh alert levels.
export default function Breakdown({ title, data, labels, colors, order, foot, note }) {
  const keys = order || Object.keys(data);
  const total = keys.reduce((a, k) => a + (data[k] || 0), 0) || 1;
  return (
    <Reveal className="panel">
      <header className="panel-head"><h2>{title}</h2>{note && <span className="muted">{note}</span>}</header>
      <div className="stack-bar" role="img" aria-label={keys.map((k) => `${labels[k]} ${data[k] || 0}`).join(', ')}>
        {keys.map((k) => <span key={k} style={{ flexGrow: data[k] || 0, background: colors[k] }} />)}
      </div>
      <ul className="legend-list">
        {keys.map((k) => <li key={k}><i style={{ background: colors[k] }} /><span>{labels[k]}</span><b>{data[k] || 0}</b><span className="muted">{Math.round(((data[k] || 0) / total) * 100)}%</span></li>)}
      </ul>
      {foot && <p className="muted small">{foot}</p>}
    </Reveal>
  );
}
