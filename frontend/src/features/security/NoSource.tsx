import { Plus, Shield } from 'lucide-react'
import { LinkButton } from '../../components/ui/LinkButton'

/** Shown instead of zeros while no security tool is connected. */
export function NoSource({ canManage }: { canManage: boolean }) {
  return (
    <>
      <section className="flex flex-col items-center gap-2.5 rounded-xl border border-line bg-inset px-6 py-16 text-center">
        <Shield className="h-[30px] w-[30px] text-text-muted" aria-hidden="true" />
        <h1 className="mt-1.5 text-[22px] font-semibold tracking-[-0.02em] text-text-primary">
          Aucune source de sécurité
        </h1>
        <p className="max-w-[520px] text-pretty text-text-secondary">
          MonoOps peut afficher ce que CrowdSec et Suricata ont déjà détecté. Il ne les installe pas
          et ne bloque rien lui-même.
        </p>
        {canManage ? (
          <LinkButton to="/security/sources/new" variant="primary" className="mt-3">
            <Plus className="h-4 w-4" aria-hidden="true" />
            Ajouter une source
          </LinkButton>
        ) : (
          <p className="mt-2 text-[13px] text-text-muted">
            Un administrateur peut ajouter une source.
          </p>
        )}
      </section>
      <div className="grid gap-x-9 md:grid-cols-2">
        <section className="flex flex-col gap-1.5 border-t border-line-strong px-0.5 py-4">
          <h2 className="text-[14.5px] font-semibold text-text-primary">CrowdSec</h2>
          <p className="text-pretty text-[13px] text-text-secondary">
            Alertes, scénarios et décisions actives, lus sur l’API locale avec un compte Machine.
            Une clé Bouncer donne les décisions seulement.
          </p>
        </section>
        <section className="flex flex-col gap-1.5 border-t border-line-strong px-0.5 py-4">
          <h2 className="text-[14.5px] font-semibold text-text-primary">Suricata</h2>
          <p className="text-pretty text-[13px] text-text-secondary">
            Alertes, signatures et adresses, lues dans un fichier EVE de cette machine ou reçues par
            syslog d’un pare-feu. Suricata n’a pas besoin d’être installé ici.
          </p>
        </section>
      </div>
    </>
  )
}
