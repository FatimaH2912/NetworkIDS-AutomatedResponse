// The dashboard's pages, rendered against the in-browser demo backend.
import { describe, it, expect, vi } from 'vitest';
import { render, screen, within, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { SourceTags, WazuhLevel } from '../src/components/ui.jsx';
import Breakdown from '../src/charts/Breakdown.jsx';
import { DEMO_USERS } from '../shared/seed.js';

// No VITE_DATA_MODE is set under test, so the client uses the demo backend.
import { api, DATA_MODE } from '../src/services/client.js';
import { AuthProvider } from '../src/lib/auth.jsx';
import Wazuh from '../src/pages/Wazuh.jsx';
import Incidents from '../src/pages/Incidents.jsx';

// Sign the test in as a demo user: the demo backend reads the user from the session.
function signInAs(role) {
  const user = DEMO_USERS.find((u) => u.role === role);
  sessionStorage.setItem('ids.session', JSON.stringify({ access_token: 'demo', user: { ...user } }));
}
const renderPage = (ui, path = '/') => render(<MemoryRouter initialEntries={[path]}><AuthProvider>{ui}</AuthProvider></MemoryRouter>);

it('runs against the demo backend', () => expect(DATA_MODE).toBe('demo'));

describe('small components', () => {
  it('SourceTags labels each detector', () => {
    render(<SourceTags sources={['network', 'wazuh']} />);
    expect(screen.getByLabelText('Detected by Network and Wazuh')).toBeTruthy();
    expect(screen.getByText('Wazuh').className).toContain('src-wazuh');
  });
  it('WazuhLevel colours by band', () => {
    render(<WazuhLevel level={12} />);
    expect(screen.getByText('12').className).toContain('wz-critical');
  });
  it('Breakdown shows each share as a percentage', () => {
    render(<Breakdown title="Detected by" data={{ A: 3, B: 1 }} labels={{ A: 'First', B: 'Second' }} colors={{ A: 'red', B: 'blue' }} />);
    expect(screen.getByText('75%')).toBeTruthy();
    expect(screen.getByText('25%')).toBeTruthy();
  });
});

describe('Wazuh page', () => {
  it('shows agents, the alert feed and active responses to an analyst', async () => {
    signInAs('ANALYST');
    renderPage(<Wazuh />, '/wazuh');
    expect(await screen.findByText('agents reporting', {}, { timeout: 3000 })).toBeTruthy();
    expect(screen.getByText('3/4')).toBeTruthy();
    for (const host of ['ubuntu-target-01', 'win-target-02', 'web-server-03', 'db-server-04']) expect(screen.getAllByText(host).length).toBeGreaterThan(0);
    expect(screen.getByText('disconnected')).toBeTruthy();

    // alert feed loads, then filtering to level 12+ leaves only critical levels
    await screen.findByText(/alerts$/, {}, { timeout: 3000 });
    fireEvent.change(screen.getByLabelText('Level'), { target: { value: '12' } });
    await vi.waitFor(async () => {
      const r = await api.wazuhAlerts({ min_level: '12' });
      const levels = [...document.querySelectorAll('tbody .wz-level')].map((el) => Number(el.textContent));
      expect(levels.length).toBe(Math.min(r.total, 20));
      expect(levels.every((l) => l >= 12)).toBe(true);
    }, { timeout: 3000 });

    fireEvent.click(screen.getByRole('tab', { name: /Active responses/ }));
    expect((await screen.findAllByText('firewall-drop')).length).toBeGreaterThan(0);
  });

  it('a viewer gets the no-permission message', async () => {
    signInAs('VIEWER');
    renderPage(<Wazuh />, '/wazuh');
    expect(await screen.findByText(/Your role doesn’t have access/, {}, { timeout: 3000 })).toBeTruthy();
  });
});

describe('Incidents page', () => {
  it('shows who detected each incident and filters by it', async () => {
    signInAs('ADMIN');
    renderPage(<Incidents />, '/incidents?detection=HYBRID');
    const table = await screen.findByRole('table', {}, { timeout: 3000 });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(within(row).getByLabelText('Detected by Network and Wazuh')).toBeTruthy();
  });
});
