/**
 * The case form for the files of a workspace: a workspace holds no package,
 * so its import of `@sip/basic-case` that resolves to nothing from the file
 * resolves from here. A pack's own dependency stands.
 */
import { registerHooks } from "node:module"

const FORM = "@sip/basic-case"

let offered = false

/** Offers the case form to every module loaded from now on. */
export const offerCaseForm = (): void => {
  if (offered) return
  offered = true
  registerHooks({
    resolve: (specifier, context, next) => {
      if (specifier !== FORM && !specifier.startsWith(`${FORM}/`)) return next(specifier, context)
      try {
        return next(specifier, context)
      } catch {
        return next(specifier, { ...context, parentURL: import.meta.url })
      }
    }
  })
}
