import { randomBytes, randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type WebAuthnCredential,
} from '@simplewebauthn/server';

import { Router } from 'express';
import type { Request, Response, NextFunction } from 'express';
import { findUserByEmail, users } from './models/user.js';

const router = Router();

const rpName = "Node Auth Lab";
const rpID = "localhost";
const origin = "http://localhost:3000"

declare module "express-session" {
  interface SessionData { 
    currentChallenge?: string;
    pendingUserId?: string;
    userId?: string;
    stepUpUntil?: number;
  }
}

router.post("/auth/register/options", async (req, res)=>{
  const { email } = req.body;

  if(!email) {
    return res.status(400).json({
      error: 'Email is required'
    });
  }

  let user = findUserByEmail(email);

  if(!user) { 
    user = {
      id: randomUUID(),
      email, 
      webAuthnUserID: randomBytes(32),
      passkeys: [],
    };
  }
  users.set(user.id, user);

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userName: user.email,
    userDisplayName: user.email,
    userID: Buffer.from(user.webAuthnUserID),
    attestationType: "none",
    excludeCredentials: user.passkeys.map((passkey)=> ({
      id: passkey.id,
      transports: passkey.transports!
    })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred'
    }
  });

  req.session.currentChallenge = options.challenge;
  req.session.pendingUserId = user.id;

  return res.json(options);
});

router.post("/auth/register/verify", async (req, res)=> {
  const userId = req.session.pendingUserId;
  const user = users.get(userId ?? "");
  if(!user || req.session.currentChallenge) {
    return res.status(400).json({
      verified: false
    });
  }

  let verification;
  try { 
    verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: req.session.currentChallenge!,
      expectedOrigin: origin,
      expectedRPID: rpID,
    })
  }catch(error){
    const errorMsg = error instanceof Error ? error.message : "Registration failed"
    return res.status(400).json({
      verified: false,
      error: errorMsg,
    })
  }

  if(!verification.verified || !verification.registrationInfo){
    return res.status(400).json({
      verified: false
    });
  }

  const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;

  user.passkeys.push({
    id: credential.id,
    publicKey: Buffer.from(credential.publicKey),
    counter: credential.counter,
    transports: credential.transports!,
    deviceType: credentialDeviceType,
    backedUp: credentialBackedUp
  });

  req.session.currentChallenge = undefined;
  req.session.pendingUserId = undefined;

  res.json({
    verified: true,
  })
});

router.post("/auth/login/options", async (req, res)=> { 
  const { email } = req.body;

  const user = findUserByEmail(email);
  if(!user) { 
    return res.status(404).json({
      error: "User not found."
    });
  }

  const options = await generateAuthenticationOptions({
    rpID,
    allowCredentials: user.passkeys.map((passkey)=> ({
      id: passkey.id,
      transports: passkey.transports,
    })),
    userVerification: "preferred",
  });

  req.session.currentChallenge = options.challenge;
  req.session.pendingUserId = user.id;

  return res.json(options);
});

router.post("/auth/login/verify", async (req, res)=> {
  const userId = req.session.pendingUserId ?? "";
  const user = users.get(userId);

  if(!user || !req.session.currentChallenge) {
    return res.status(400).json({
      verified: false,
    });
  }

  const passkey = user.passkeys.find((item)=> item.id === req.body.id);

  if(!passkey) {
    return res.status(400).json({
      verified: false,
      error: "Passkey not found"
    });
  }

  const credential: WebAuthnCredential = {
    id: passkey.id,
    publicKey: Buffer.from(passkey.publicKey),
    counter: passkey.counter,
    transports: passkey.transports,
  }

  let verification;

  try {
    verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: req.session.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential,
      requireUserVerification: true,
    });
  }catch (error){ 
    const errorMsg = error instanceof Error ? error.message : "Authentication failed";
    return res.status(400).json({
      verified: false,
      error: errorMsg,
    })
  }

  if(!verification.verified) {
    return res.status(400).json({
      verified: false
    });
  }

  passkey.counter = verification.authenticationInfo.newCounter;

  req.session.userId = user.id;
  req.session.currentChallenge = undefined;
  req.session.pendingUserId = undefined;

  return res.json({
    verified: true,
  })
});



router.get("/me", async (req, res) => {
  const userId = req.session.userId ?? "";
  const user = users.get(userId);
  
  if(!user) { 
    return res.status(404).json({
      error: "User not found",
    });
  }

  return res.json({
    id: user.id,
    email: user.email,
    passkeys: user.passkeys.length,
  });
});

router.post("/auth/step-up/options", requireSession, async (req, res)=> {
  const userId = req.session.userId ?? "";
  const user = users.get(userId);

  if(!user){
    return res.status(404).json({
      error: "User not found."
    });
  }

  const options = await generateAuthenticationOptions({
    rpID,
    allowCredentials: user.passkeys.map((passkey)=> ({
      id: passkey.id,
      transports: passkey.transports!
    })),
    userVerification: 'required'
  });

  req.session.currentChallenge = options.challenge;
  
  return res.json(options);
});

router.post("/auth/ste-up/verify", requireSession, async (req, res)=> {
  const userId = req.session.userId ?? "";
  const user = users.get(userId);
  const passkey = user?.passkeys.find((item)=> item.id === req.body.id);

  if(!user || !passkey || !req.session.currentChallenge) {
    return res.status(400).json({
      verified: false,
    });
  }

  let verification;

  try {
    verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: req.session.currentChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: passkey.id,
        publicKey: Buffer.from(passkey.publicKey),
        counter: passkey.counter,
        transports: passkey.transports,
      },
      requireUserVerification: true,
    });
  }catch (error) {
    const errorMsg = error instanceof Error ? error.message : "Step-up failed.";
    return res.status(400).json({
      verified: false,
      error: errorMsg,
    });
  }

  if(!verification.verified) {
    return res.status(400).json({
      verified: false,
    });
  }

  passkey.counter = verification.authenticationInfo.newCounter;
  req.session.stepUpUntil = Date.now() + (1000 * 60 * 5); // 5min
  req.session.currentChallenge = undefined;

  return res.json({
    verified: true,
  });
});

router.post("/billing/payout", requireSession, requireRecentStepUp, async (req, res) => {
  return res.json({
    confirmed: true,
  });
});

function requireSession(
  req: Request,
  res: Response,
  next: NextFunction,
){
  if(!req.session.userId) { 
    return res.status(401).json({
      error: "Unauthorized"
    });
  }
  return next();
}

function requireRecentStepUp(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  if(!req.session.stepUpUntil || req.session.stepUpUntil < Date.now()) {
    return res.status(403).json({
      error: "Fresh verification required.",
    });
  }

  return next();
}
