// A list the browser holds in full, drawn a page at a time.
//
// Filtering thousands of rows takes a millisecond or two; drawing them is what makes
// a page lag, on any laptop. So a list that grows with an account (zones, resources,
// repositories, hostnames, the findings under one check) keeps every row for its
// filters, counts, Copy and CSV, and draws fifty. A selection, "Copy shown" and a
// download still cover every row that matches, not only the page.

import { useCallback, useMemo, useState, type ReactNode } from "react";
import { Pagination } from "@cloudflare/kumo";
import { clampPage } from "../lib.ts";

/** Rows drawn at once. */
export const PER_PAGE = 50;

export interface Paged<T> {
  /** The rows of the page shown. */
  shown: T[];
  page: number;
  setPage: (page: number) => void;
  /** The pager for the list's footer, or null when everything fits on one page. */
  pager: ReactNode;
}

/**
 * One page of `rows`. The page goes back to the first whenever `resetOn` changes (the filters, the tab, the sort), and
 * to the last that still exists when the list shrinks under it. Give `rows` the same array until it changes (useMemo),
 * so the page is the same array too and a memoized table isn't drawn again.
 */
export function usePaged<T>(rows: T[], resetOn: unknown = null, perPage = PER_PAGE): Paged<T> {
  const key = JSON.stringify(resetOn);
  const [at, setAt] = useState({ key, page: 1 });
  const page = clampPage(at.key === key ? at.page : 1, rows.length, perPage);
  const setPage = useCallback((p: number) => setAt({ key, page: p }), [key]);
  const shown = useMemo(() => (rows.length > perPage ? rows.slice((page - 1) * perPage, page * perPage) : rows), [rows, page, perPage]);
  const pager = rows.length > perPage ? <Pagination page={page} setPage={setPage} perPage={perPage} totalCount={rows.length} /> : null;
  return { shown, page, setPage, pager };
}
