import type { Dataset } from './types';
import { findProblems } from './validate';
import evidence from './evidence.json';

/** The only place that knows where data comes from. It is part of the build, so the page also works without a web server. */
export function loadEvidence(): Dataset {
  const data = evidence as unknown as Dataset;
  const problems = findProblems(data);
  if (problems.length) throw new Error(`Dataset failed integrity checks: ${problems.join('; ')}`);
  return data;
}
