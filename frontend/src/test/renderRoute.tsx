import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { RefreshProvider } from '../lib/refresh'
import { PageAddress } from './PageAddress'

/** Renders a page at its route; any other address only shows where it leads. */
export function renderRoute(path: string, at: string, page: ReactNode) {
  return render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <RefreshProvider>
        <MemoryRouter initialEntries={[at]}>
          <PageAddress />
          <Routes>
            <Route path={path} element={page} />
            <Route path="*" element={null} />
          </Routes>
        </MemoryRouter>
      </RefreshProvider>
    </QueryClientProvider>,
  )
}
