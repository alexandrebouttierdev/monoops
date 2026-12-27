import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useForm } from 'react-hook-form'
import { useSession } from '../../hooks/useSession'
import { updateQueryKey, useUpdateStatus } from '../../hooks/useUpdateStatus'
import { checkForUpdate, requestUpdate } from '../../lib/api/updates'
import { canManageUpdates } from '../../lib/roles'
import {
  checkFailureText,
  installCommand,
  noteLines,
  updateObstacle,
  updateOutcome,
  updateSteps,
  versionSummary,
} from '../../lib/updates'
import { updateConfirmationSchema, type UpdateConfirmationValues } from '../../schemas/update'

/** Version card of the settings: latest release and update from the interface. */
export function useVersionCard() {
  const queryClient = useQueryClient()
  const { user } = useSession()
  const canManage = canManageUpdates(user?.role)
  const query = useUpdateStatus()
  const status = query.data
  const release = status?.latest?.newer ? status.latest : null
  const running = status?.run?.state === 'running' ? status.run : null

  // The confirmation belongs to one version: another release closes it.
  const [confirming, setConfirming] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const schema = useMemo(
    () => updateConfirmationSchema(release?.version ?? '', release?.major ?? false),
    [release?.version, release?.major],
  )
  const form = useForm<UpdateConfirmationValues>({
    resolver: zodResolver(schema),
    defaultValues: { confirmation: '' },
  })
  const check = useMutation({
    mutationFn: checkForUpdate,
    onSuccess: (checked) => queryClient.setQueryData(updateQueryKey, checked),
  })
  const install = useMutation({
    mutationFn: (request: { version: string; confirmation: string }) =>
      requestUpdate(request.version, request.confirmation),
    onSuccess: () => setConfirming(null),
    onSettled: () => queryClient.invalidateQueries({ queryKey: updateQueryKey }),
  })

  // The files of this page were replaced by the update it followed.
  const followed = useRef<string | null>(null)
  const run = status?.run
  useEffect(() => {
    if (run?.state === 'running') followed.current = run.id
    else if (run?.state === 'succeeded' && followed.current === run.id) window.location.reload()
  }, [run?.id, run?.state])

  const obstacle = status ? updateObstacle(status) : null
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined

  return {
    isLoading: query.isLoading,
    /** Only without any answer: the Manager is silent while it restarts. */
    errorMessage: query.isError && !status ? query.error.message : null,
    retry: () => void query.refetch(),
    currentVersion: status?.currentVersion ?? null,
    summary: status ? versionSummary(status) : null,
    checkedAt: status?.checkedAt ?? null,
    checkDisabled: status ? !status.checkEnabled : false,
    checkFailure: status ? checkFailureText(status) : null,
    release,
    notes: noteLines(release?.notes ?? ''),
    progress: running
      ? { version: running.to, steps: updateSteps(running), disconnected: query.isError }
      : null,
    outcome: status ? updateOutcome(status) : null,
    obstacle: canManage && !running ? obstacle : null,
    command: installCommand,
    /** Copy needs a secure context (HTTPS or localhost); the text can be selected otherwise. */
    canCopy: clipboard !== undefined,
    copied,
    copyCommand: () => {
      clipboard?.writeText(installCommand).then(
        () => setCopied(true),
        () => setCopied(false),
      )
    },
    canCheck: canManage && !running,
    check: () => check.mutate(),
    isChecking: check.isPending,
    checkError: check.error?.message ?? null,
    canInstall: canManage && release !== null && obstacle === null && !running,
    confirming: release !== null && confirming === release.version && !running,
    askConfirmation: () => {
      install.reset()
      form.reset()
      setConfirming(release?.version ?? null)
    },
    cancel: () => setConfirming(null),
    register: form.register,
    confirmationError: form.formState.errors.confirmation?.message ?? null,
    onConfirm: form.handleSubmit((values) => {
      if (release) {
        install.mutate({ version: release.version, confirmation: values.confirmation.trim() })
      }
    }),
    isRequesting: install.isPending,
    requestError: install.error?.message ?? null,
  }
}

export type VersionCardModel = ReturnType<typeof useVersionCard>
