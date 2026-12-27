import { canManageUpdates } from '../lib/roles'
import { updateNotice } from '../lib/updates'
import { APP_VERSION } from '../lib/version'
import { useSession } from './useSession'
import { useUpdateStatus } from './useUpdateStatus'

/** Update signal of the navigation. */
export function useUpdateNotice() {
  const { user } = useSession()
  const { data } = useUpdateStatus()
  return {
    notice: updateNotice(data, APP_VERSION, canManageUpdates(user?.role)),
    reload: () => window.location.reload(),
  }
}
