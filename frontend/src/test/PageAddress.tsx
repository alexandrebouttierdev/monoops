import { useLocation } from 'react-router-dom'

/** The address the page under test leads to. */
export function PageAddress() {
  const { pathname, search } = useLocation()
  return <output aria-label="Adresse de la page">{pathname + search}</output>
}
