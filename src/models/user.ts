import type { AuthenticatorTransportFuture, Uint8Array_ } from "@simplewebauthn/server";

type Passkey = {
  id: string;
  publicKey: Uint8Array;
  counter: number;
  deviceType: "singleDevice" | "multiDevice";
  backedUp: boolean;
  transports?: AuthenticatorTransportFuture[];
}

type User = {
  id: string;
  email: string;
  webAuthnUserID: Uint8Array;
  passkeys: Passkey[];
}

const users = new Map<string, User>();

function findUserByEmail(email: string) {
  return [...users.values()].find((user) => user.email === email);
}

export { users, findUserByEmail }