import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { useLocation, useNavigate, useParams } from 'react-router-dom'
import { securityModuleQueryKey, useSecuritySources } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import {
  createSecuritySource,
  testSecuritySource,
  updateSecuritySource,
  type SecuritySource,
} from '../../lib/api/securityModule'
import { formatDate } from '../../lib/format'
import { canManageSecurity } from '../../lib/roles'
import {
  certificateDownload,
  keepsSecret,
  newSourceValues,
  preparation,
  sourceForms,
  sourceInput,
  sourceToValues,
  suricataEventTypes,
  syslogProtocols,
  testSteps,
  testVerdict,
} from '../../lib/securitySource'
import {
  crossesNetworkInClear,
  parseSourceUrl,
  securitySourceSchema,
  type SecuritySourceValues,
} from '../../schemas/securitySource'

const listPath = '/security/sources'

/** Which source SecuritySourcePage edits; null for a new one. */
export function useSecuritySourcePage() {
  const { sourceID } = useParams()
  const { user } = useSession()
  const { state, data, sources } = useSecuritySources()
  const location = useLocation()
  const source = sources.find((candidate) => candidate.id === sourceID) ?? null
  return {
    isNew: sourceID === undefined,
    canManage: canManageSecurity(user?.role),
    state,
    source,
    /** The form needs the stored values, or where a new source may read. */
    ready: sourceID === undefined ? data !== undefined : source !== null,
    missing: sourceID !== undefined && data !== undefined && source === null,
    secretsAvailable: data?.secretsAvailable ?? true,
    machine: {
      eveDirectories: data?.eveDirectories ?? [],
      syslogEnabled: data?.syslogEnabled ?? false,
    },
    /** The certificate MonoOps just made still has to reach the sender. */
    justAdded: (location.state as { added?: boolean } | null)?.added === true,
  }
}

export type SourceMachine = ReturnType<typeof useSecuritySourcePage>['machine']

/** Form of a source, its test and what to prepare in the tool. */
export function useSecuritySourceForm(source: SecuritySource | null, machine: SourceMachine) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const secretKept = (values: SecuritySourceValues) =>
    source !== null && keepsSecret(source, values)
  const form = useForm<SecuritySourceValues>({
    resolver: zodResolver(
      securitySourceSchema({ secretKept, directories: machine.eveDirectories }),
    ),
    defaultValues: source
      ? sourceToValues(source)
      : newSourceValues({
          eveDirectories: machine.eveDirectories,
          hostname: window.location.hostname,
        }),
  })
  const values = useWatch({ control: form.control }) as SecuritySourceValues
  const [copied, setCopied] = useState(false)

  const test = useMutation({
    mutationFn: (tested: SecuritySourceValues) =>
      testSecuritySource(source?.id ?? null, sourceInput(tested)),
  })
  const save = useMutation({
    mutationFn: (saved: SecuritySourceValues) =>
      source
        ? updateSecuritySource(source.id, sourceInput(saved))
        : createSecuritySource(sourceInput(saved)),
    onSuccess: async (stored, saved) => {
      await queryClient.invalidateQueries({ queryKey: securityModuleQueryKey })
      const made =
        saved.form === 'syslog' && saved.protocol === 'tls' && saved.certificateMode === 'create'
      if (!made) return navigate(listPath)
      // The sender needs the new certificate: its page shows it.
      form.reset(sourceToValues(stored))
      navigate(`${listPath}/${stored.id}`, { replace: true, state: { added: true } })
    },
  })
  const prepared = preparation(values)
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined
  const copy = (text: string | null) =>
    text &&
    clipboard?.writeText(text).then(
      () => setCopied(true),
      () => setCopied(false),
    )
  // A result only speaks for the values it was obtained with.
  const tested = test.variables && JSON.stringify(test.variables) === JSON.stringify(values)
  const stored = source?.settings?.certificate

  return {
    register: form.register,
    errors: form.formState.errors,
    form: values.form,
    forms: source ? null : sourceForms,
    setForm: (next: SecuritySourceValues['form']) => {
      form.setValue('form', next, { shouldDirty: true })
      form.clearErrors()
      setCopied(false)
    },
    access: values.access,
    setAccess: (access: SecuritySourceValues['access']) => {
      form.setValue('access', access, { shouldDirty: true })
      form.setValue('secret', '')
      form.clearErrors()
      setCopied(false)
    },
    inClear: crossesNetworkInClear(values.url) ? values.url.trim() : null,
    isHttps: parseSourceUrl(values.url)?.protocol === 'https:',
    secretKept: secretKept(values),
    /** What the configuration of the machine forbids, whatever is typed here. */
    closed:
      values.form === 'syslog' && !machine.syslogEnabled
        ? ('syslog' as const)
        : values.form === 'file' && machine.eveDirectories.length === 0
          ? ('file' as const)
          : null,
    directories: machine.eveDirectories.join(', '),
    protocols: syslogProtocols,
    encrypted: values.protocol === 'tls',
    certificateMode: values.certificateMode,
    certificateModes: [
      ...(stored ? [{ value: 'keep', label: 'Garder le certificat actuel' }] : []),
      { value: 'create', label: stored ? 'En créer un nouveau' : 'Créé par MonoOps' },
      { value: 'paste', label: 'Le mien' },
    ],
    eventTypes: suricataEventTypes,
    onSubmit: form.handleSubmit((valid) => save.mutate(valid)),
    isSaving: save.isPending,
    saveError: save.error?.message ?? null,
    onTest: form.handleSubmit((valid) => test.mutate(valid)),
    isTesting: test.isPending,
    test:
      tested && test.data
        ? {
            verdict: testVerdict(test.data),
            steps: testSteps(test.data, sourceInput(test.variables)),
          }
        : null,
    testError: tested ? (test.error?.message ?? null) : null,
    testOutdated: !tested && test.data !== undefined,
    preparation: prepared,
    /** Copy needs a secure context (HTTPS or localhost); the text can be selected otherwise. */
    canCopy: clipboard !== undefined,
    copied,
    copyCommand: () => copy(prepared.command),
    /** The certificate the senders must trust, once it is stored. */
    certificate:
      values.form === 'syslog' && stored
        ? {
            text: stored,
            expires: formatDate(source?.certificateExpiresAt),
            download: certificateDownload(stored),
          }
        : null,
  }
}

export type SecuritySourceFormModel = ReturnType<typeof useSecuritySourceForm>
