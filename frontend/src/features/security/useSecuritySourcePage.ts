import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { useNavigate, useParams } from 'react-router-dom'
import { securityModuleQueryKey, useSecuritySources } from '../../hooks/useSecuritySources'
import { useSession } from '../../hooks/useSession'
import {
  createSecuritySource,
  testSecuritySource,
  updateSecuritySource,
  type SecuritySource,
} from '../../lib/api/securityModule'
import { canManageSecurity } from '../../lib/roles'
import {
  emptySourceValues,
  keepsSecret,
  preparation,
  sourceInput,
  sourceToValues,
  testSteps,
  testVerdict,
} from '../../lib/securityModule'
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
  const source = sources.find((candidate) => candidate.id === sourceID) ?? null
  return {
    isNew: sourceID === undefined,
    canManage: canManageSecurity(user?.role),
    state,
    source,
    /** The form needs the stored values: it waits for them, not for a new source. */
    ready: sourceID === undefined || source !== null,
    missing: sourceID !== undefined && data !== undefined && source === null,
    secretsAvailable: data?.secretsAvailable ?? true,
  }
}

/** Form of a source, its test and the command that prepares CrowdSec. */
export function useSecuritySourceForm(source: SecuritySource | null) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const secretKept = (values: SecuritySourceValues) =>
    source !== null && keepsSecret(source, values)
  const form = useForm<SecuritySourceValues>({
    resolver: zodResolver(securitySourceSchema(secretKept)),
    defaultValues: source ? sourceToValues(source) : emptySourceValues,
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
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: securityModuleQueryKey })
      navigate(listPath)
    },
  })
  const prepared = preparation(values.access)
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined
  // A result only speaks for the values it was obtained with.
  const tested = test.variables && JSON.stringify(test.variables) === JSON.stringify(values)

  return {
    register: form.register,
    errors: form.formState.errors,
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
    onSubmit: form.handleSubmit((valid) => save.mutate(valid)),
    isSaving: save.isPending,
    saveError: save.error?.message ?? null,
    onTest: form.handleSubmit((valid) => test.mutate(valid)),
    isTesting: test.isPending,
    test:
      tested && test.data
        ? {
            verdict: testVerdict(test.data),
            steps: testSteps(test.data, test.variables.access),
          }
        : null,
    testError: tested ? (test.error?.message ?? null) : null,
    testOutdated: !tested && test.data !== undefined,
    preparation: prepared,
    /** Copy needs a secure context (HTTPS or localhost); the text can be selected otherwise. */
    canCopy: clipboard !== undefined,
    copied,
    copyCommand: () =>
      clipboard?.writeText(prepared.command).then(
        () => setCopied(true),
        () => setCopied(false),
      ),
  }
}
