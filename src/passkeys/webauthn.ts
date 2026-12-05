/** `@simplewebauthn/server` as yugate uses it: RP ID = issuer host, user verification required. */
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { Passkey } from "./store";

// One owner, so one user handle.
const USER_ID = new Uint8Array(new TextEncoder().encode("owner"));

export const registrationOptions = (issuer: URL, existing: Passkey[]) =>
  generateRegistrationOptions({
    rpName: "yugate",
    rpID: issuer.hostname,
    userName: "owner",
    userID: USER_ID,
    attestationType: "none",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    excludeCredentials: existing.map(({ id, transports }) => ({
      id,
      transports: transports as AuthenticatorTransport[],
    })),
  });

/** No `allowCredentials`: the authenticator offers its discoverable credential. */
export const authenticationOptions = (issuer: URL) =>
  generateAuthenticationOptions({ rpID: issuer.hostname, userVerification: "required" });

const expected = (issuer: URL, challenge: string) => ({
  expectedChallenge: challenge,
  expectedOrigin: issuer.origin,
  expectedRPID: issuer.hostname,
  requireUserVerification: true,
});

/** The new passkey, or null for any response that does not verify. */
export async function verifyRegistration(issuer: URL, challenge: string, response: unknown): Promise<Passkey | null> {
  try {
    const result = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      ...expected(issuer, challenge),
    });
    if (!result.verified) return null;
    const { credential, credentialBackedUp } = result.registrationInfo;
    return {
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: credential.transports ?? [],
      backedUp: credentialBackedUp,
    };
  } catch {
    // The library's messages quote the response; they are not logged (ADR-0013).
    return null;
  }
}

/** The passkey's new counter and backup state, or null for any assertion that does not verify. */
export async function verifyAssertion(issuer: URL, challenge: string, response: unknown, passkey: Passkey) {
  try {
    const result = await verifyAuthenticationResponse({
      response: response as AuthenticationResponseJSON,
      credential: {
        id: passkey.id,
        publicKey: passkey.publicKey,
        counter: passkey.counter,
        transports: passkey.transports as AuthenticatorTransport[],
      },
      ...expected(issuer, challenge),
    });
    const { newCounter, credentialBackedUp } = result.authenticationInfo;
    return result.verified ? { counter: newCounter, backedUp: credentialBackedUp } : null;
  } catch {
    return null;
  }
}
