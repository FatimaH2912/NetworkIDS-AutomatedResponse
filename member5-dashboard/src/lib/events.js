import { useEffect } from 'react';

// Lets the simulate control (and other mutations) tell open pages to refresh.
export const notifyDataChanged = () => window.dispatchEvent(new Event('ids:data-changed'));
export function useDataChanged(fn) {
  useEffect(() => {
    const h = () => fn(true);
    window.addEventListener('ids:data-changed', h);
    return () => window.removeEventListener('ids:data-changed', h);
  }, [fn]);
}
