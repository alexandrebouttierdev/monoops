import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createSecuritySource,
  listSecuritySources,
  testSecuritySource,
  updateSecuritySource,
} from '../../lib/api/securityModule'
import type { Role } from '../../lib/api/auth'
import { renderRoute } from '../../test/renderRoute'
import {
  eveSource,
  securitySource,
  sourceList,
  sourceTest,
  syslogSource,
} from '../../test/security'
import { SecuritySourcePage } from './SecuritySourcePage'

vi.mock('../../lib/api/securityModule', () => ({
  createSecuritySource: vi.fn(),
  listSecuritySources: vi.fn(),
  testSecuritySource: vi.fn(),
  updateSecuritySource: vi.fn(),
}))
const session = vi.hoisted(() => ({ role: 'admin' as Role }))
vi.mock('../../hooks/useSession', () => ({ useSession: () => ({ user: { role: session.role } }) }))

const add = () =>
  renderRoute('/security/sources/new', '/security/sources/new', <SecuritySourcePage />)
const edit = (id = 's1') =>
  renderRoute('/security/sources/:sourceID', `/security/sources/${id}`, <SecuritySourcePage />)
const address = () => screen.getByLabelText('Adresse de la page').textContent
const field = (name: string) => screen.findByLabelText(name)
const retype = async (name: string, value: string) => {
  const input = await field(name)
  await userEvent.clear(input)
  await userEvent.type(input, value)
}

describe('SecuritySourcePage', () => {
  beforeEach(() => {
    session.role = 'admin'
    vi.resetAllMocks()
    vi.mocked(listSecuritySources).mockResolvedValue(sourceList([securitySource()]))
  })

  it('tests the values typed before anything is stored, then adds the source', async () => {
    vi.mocked(testSecuritySource).mockResolvedValue(
      sourceTest({
        ok: false,
        steps: [
          { name: 'address', status: 'ok', error: null },
          { name: 'certificate', status: 'skipped', error: null },
          {
            name: 'authentication',
            status: 'failed',
            error: { code: 'authentication', status: 401 },
          },
          { name: 'read', status: 'skipped', error: null },
        ],
      }),
    )
    vi.mocked(createSecuritySource).mockResolvedValue(securitySource())
    add()
    await userEvent.type(await field('Nom'), 'LAPI')
    await userEvent.click(screen.getByRole('button', { name: 'Tester' }))
    expect(await screen.findByText('Mot de passe requis')).toBeInTheDocument()
    expect(testSecuritySource).not.toHaveBeenCalled()

    await userEvent.type(await field('Mot de passe'), 'wrong')
    await userEvent.click(screen.getByRole('button', { name: 'Tester' }))
    expect(await screen.findByText('échec à l’étape 3 sur 4')).toBeInTheDocument()
    expect(createSecuritySource).not.toHaveBeenCalled()
    expect(vi.mocked(testSecuritySource).mock.calls[0]).toMatchObject([null, { secret: 'wrong' }])

    // The result no longer speaks for what is in the form.
    await retype('Mot de passe', 'right')
    expect(
      await screen.findByText('Les réglages ont changé depuis le dernier test.'),
    ).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Ajouter la source' }))
    await waitFor(() => expect(address()).toBe('/security/sources'))
    expect(vi.mocked(createSecuritySource).mock.calls[0][0]).toMatchObject({
      name: 'LAPI',
      access: 'machine',
      secret: 'right',
    })
  })

  it('asks for a key instead of an account, with the matching command', async () => {
    add()
    await field('Identifiant')
    expect(screen.getByText('sudo cscli machines add monoops --auto -f -')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Clé Bouncer/ }))
    expect(screen.queryByLabelText('Identifiant')).not.toBeInTheDocument()
    expect(screen.getByText('sudo cscli bouncers add monoops')).toBeInTheDocument()
  })

  it('wants an explicit yes before a secret crosses the network in clear', async () => {
    vi.mocked(createSecuritySource).mockResolvedValue(securitySource())
    add()
    await userEvent.type(await field('Nom'), 'LAPI')
    await userEvent.type(await field('Mot de passe'), 'x')
    await retype('Adresse de la LAPI', 'http://192.0.2.20:8080')
    await userEvent.click(screen.getByRole('button', { name: 'Ajouter la source' }))
    expect(await screen.findByText(/Confirmez, ou utilisez/)).toBeInTheDocument()
    expect(createSecuritySource).not.toHaveBeenCalled()
    await userEvent.click(screen.getByLabelText(/J’accepte que ce secret circule en clair/))
    await userEvent.click(screen.getByRole('button', { name: 'Ajouter la source' }))
    await waitFor(() => expect(createSecuritySource).toHaveBeenCalled())
  })

  it('keeps the stored secret until the address changes', async () => {
    vi.mocked(updateSecuritySource).mockResolvedValue(securitySource())
    edit()
    expect(await screen.findByText('Vide : le secret enregistré est gardé.')).toBeInTheDocument()
    await retype('Adresse de la LAPI', 'https://192.0.2.20:8080')
    await userEvent.click(screen.getByRole('button', { name: 'Enregistrer' }))
    expect(await screen.findByText('Mot de passe requis')).toBeInTheDocument()
    await retype('Adresse de la LAPI', 'http://127.0.0.1:8080')
    await userEvent.click(screen.getByRole('button', { name: 'Enregistrer' }))
    await waitFor(() => expect(updateSecuritySource).toHaveBeenCalled())
    expect(vi.mocked(updateSecuritySource).mock.calls[0][1]).not.toHaveProperty('secret')
  })

  it('keeps the form and shows why the server refused', async () => {
    vi.mocked(updateSecuritySource).mockRejectedValue(new Error('Nombre maximal atteint'))
    edit()
    await userEvent.click(await screen.findByRole('button', { name: 'Enregistrer' }))
    expect(await screen.findByText('Nombre maximal atteint')).toBeInTheDocument()
    expect(await field('Nom')).toHaveValue('LAPI locale')
  })

  it('adds an EVE file without any secret', async () => {
    vi.mocked(createSecuritySource).mockResolvedValue(eveSource())
    add()
    await userEvent.click(await screen.findByRole('button', { name: /^Suricata, fichier/ }))
    expect(screen.queryByLabelText('Mot de passe')).not.toBeInTheDocument()
    expect(screen.getByText(/Dossiers autorisés sur cette machine : \/var\/log/)).toBeVisible()
    await userEvent.type(await field('Nom'), 'Sonde')
    await userEvent.click(screen.getByLabelText(/^DNS/))
    await userEvent.click(screen.getByRole('button', { name: 'Ajouter la source' }))
    await waitFor(() => expect(address()).toBe('/security/sources'))
    expect(vi.mocked(createSecuritySource).mock.calls[0][0]).toEqual({
      name: 'Sonde',
      type: 'suricata',
      enabled: true,
      access: 'file',
      settings: { path: '/var/log/suricata/eve.json', eventTypes: ['dns'] },
    })
  })

  it('shows the certificate to give to the sender once the port is added', async () => {
    const added = syslogSource()
    vi.mocked(createSecuritySource).mockImplementation(async () => {
      vi.mocked(listSecuritySources).mockResolvedValue(sourceList([added]))
      return added
    })
    renderRoute(
      '/security/sources/*',
      '/security/sources/new',
      <Routes>
        <Route path="new" element={<SecuritySourcePage />} />
        <Route path=":sourceID" element={<SecuritySourcePage />} />
      </Routes>,
    )
    await userEvent.click(await screen.findByRole('button', { name: /^Suricata, syslog/ }))
    await userEvent.type(await field('Nom'), 'Pare-feu')
    await userEvent.type(await field('Expéditeurs autorisés'), '192.0.2.1')
    await retype('Adresse de MonoOps vue par l’expéditeur', 'monoops.example')
    await userEvent.click(screen.getByRole('button', { name: 'Ajouter la source' }))
    expect(await screen.findByText(/Il reste à donner le certificat/)).toBeInTheDocument()
    expect(address()).toBe('/security/sources/fw')
    expect(screen.getByRole('link', { name: 'Télécharger' })).toHaveAttribute(
      'download',
      'monoops-syslog.pem',
    )
    expect(screen.getByLabelText('Certificat présenté aux expéditeurs')).toHaveValue('keep')
    expect(vi.mocked(createSecuritySource).mock.calls[0][0]).toMatchObject({
      certificateName: 'monoops.example',
      settings: { protocol: 'tls', port: 6514, senders: ['192.0.2.1'], certificate: '' },
    })
  })

  it('says what the configuration of the machine forbids', async () => {
    vi.mocked(listSecuritySources).mockResolvedValue(
      sourceList([], { syslogEnabled: false, eveDirectories: [] }),
    )
    add()
    await userEvent.click(await screen.findByRole('button', { name: /^Suricata, syslog/ }))
    expect(screen.getByText('security_syslog_enabled')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /^Suricata, fichier/ }))
    expect(screen.getByText('security_eve_directories')).toBeInTheDocument()
  })

  it('refuses who is not an administrator and an unknown source', async () => {
    const { unmount } = edit('gone')
    expect(await screen.findByText('Source introuvable')).toBeInTheDocument()
    unmount()
    session.role = 'operator'
    add()
    expect(await screen.findByText('Réservé aux administrateurs')).toBeInTheDocument()
    expect(screen.queryByLabelText('Nom')).not.toBeInTheDocument()
  })
})
