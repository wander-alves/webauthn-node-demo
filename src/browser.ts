import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

async function registrationPassKey(email: string) { 
  const optionResponse = await fetch("/auth/register/options", {
    method: 'POST',
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(email),
  });
  const optionsJSON = await optionResponse.json();

  const registrationResponse = await startRegistration({ optionsJSON });

  const verifyResponse = await fetch("/auth/register/verify", {
    method: 'POST',
    headers: { 
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(registrationResponse),
  });

  return verifyResponse.json();
}

async function loginWithPasskey (email: string) { 
  const optionsResponse = await fetch("/auth/login/options", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ email }),
  });

  const optionsJSON = await optionsResponse.json();

  const authenticationResponse = await startAuthentication({ optionsJSON });

  const verifyResponse = await fetch("/auth/login/verify", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(authenticationResponse),
  });
  
  return verifyResponse.json();
}

export { registrationPassKey }