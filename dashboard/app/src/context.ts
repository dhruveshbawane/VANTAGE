import { createContext, useContext } from 'react';
import type { Dataset } from './dataset/types';
import type { Scope } from './dataset/selectors';

export interface AppState { data: Dataset; scope: Scope; setScope: (s: Scope) => void }
export const AppContext = createContext<AppState | null>(null);
export function useApp(): AppState {
  const v = useContext(AppContext);
  if (!v) throw new Error('AppContext is missing');
  return v;
}
