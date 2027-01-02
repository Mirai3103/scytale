import { useQuery } from "@tanstack/react-query";
import {
  getOrganizationOptions,
  listOrganizationsOptions,
} from "@/api/generated/@tanstack/react-query.gen";

/** The signed-in User's Organizations, ordered by slug by the server. */
export function useOrganizations() {
  return useQuery({
    ...listOrganizationsOptions(),
    staleTime: 60_000,
  });
}

/** One Organization, only when the signed-in User holds a Membership in it. */
export function useOrganization(organizationId: string) {
  return useQuery({
    ...getOrganizationOptions({ path: { organization_id: organizationId } }),
    staleTime: 60_000,
  });
}
