import type { Input } from "alchemy/Input";
import type { Resource } from "alchemy/Resource";

export type CasOp = "read" | "write";
export type DoOp = "call" | "cast";

export interface DoCapability {
  readonly worker?: string;
  readonly class: string;
  readonly ops: readonly DoOp[];
}

export interface DoBindingData {
  readonly worker?: Input<string>;
  readonly class: string;
  readonly ops: readonly DoOp[];
}

export interface AlakirCapabilities {
  readonly secrets?: readonly string[];
  readonly databases?: readonly string[];
  readonly dos?: readonly DoCapability[];
  readonly services?: readonly string[];
  readonly cas?: readonly CasOp[];
  readonly leases?: readonly string[];
  readonly egress?: readonly string[];
}

export interface AlakirServiceBinding {
  readonly env?: Record<string, unknown>;
  readonly database?: { readonly name: Input<string>; readonly branch?: string };
  readonly secret?: { readonly name: Input<string> };
  readonly cas?: readonly CasOp[];
  readonly do?: DoBindingData;
  readonly lease?: string;
  readonly service?: string;
  readonly egress?: string;
}

export const isAlakirServiceHost = (
  value: unknown,
): value is Resource<string, any, any, AlakirServiceBinding> =>
  typeof value === "object" &&
  value !== null &&
  (value as { Type?: string }).Type === "Alakir.Service";

export const sanitizeResourceName = (raw: string): string => {
  const cleaned = raw
    .toLowerCase()
    .replaceAll(/[^a-z0-9_-]+/g, "-")
    .replaceAll(/^-+|-+$/g, "");
  const prefixed = /^[a-z]/.test(cleaned) ? cleaned : `a-${cleaned}`;
  return prefixed.slice(0, 48);
};
