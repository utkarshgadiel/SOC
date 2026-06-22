import {
  createUserWithEmailAndPassword,
  sendEmailVerification,
  signInWithEmailAndPassword,
  signOut,
  signInWithPopup,
  GoogleAuthProvider,
  type User,
} from "firebase/auth";
import { FirebaseError } from "firebase/app";
import { auth } from "@/lib/firebase";
import { sendPasswordResetEmail } from "firebase/auth";
const googleProvider = new GoogleAuthProvider();

/**
 * Centralized Firebase Authentication logic for Sentinel.
 * UI components should call these functions rather than touching
 * `firebase/auth` directly, so error handling and verification rules
 * stay consistent across the login and signup flows.
 */

export type AuthErrorCode =
  | "auth/email-already-in-use"
  | "auth/invalid-email"
  | "auth/weak-password"
  | "auth/invalid-credential"
  | "auth/user-disabled"
  | "auth/too-many-requests"
  | "auth/network-request-failed"
  | "auth/email-not-verified"
  | "auth/unknown";

/**
 * Typed error thrown by every function in this module. UI code can
 * branch on `error.code` (e.g. to special-case "email-not-verified")
 * and always has a human-readable `message` to render directly.
 */
export class AuthError extends Error {
  code: AuthErrorCode;

  constructor(code: AuthErrorCode, message: string) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

const ERROR_MESSAGES: Partial<Record<AuthErrorCode, string>> = {
  "auth/email-already-in-use": "An account with this email already exists.",
  "auth/invalid-email": "Enter a valid email address.",
  "auth/weak-password": "Password must be at least 6 characters.",
  "auth/invalid-credential": "Incorrect email or password.",
  "auth/user-disabled": "This account has been disabled. Contact your administrator.",
  "auth/too-many-requests": "Too many attempts. Wait a moment before trying again.",
  "auth/network-request-failed": "Network error. Check your connection and try again.",
};

function toAuthError(error: unknown): AuthError {
  if (error instanceof AuthError) return error;

  if (error instanceof FirebaseError) {
    const code = error.code as AuthErrorCode;
    const message = ERROR_MESSAGES[code] ?? "Something went wrong. Please try again.";
    return new AuthError(code, message);
  }

  return new AuthError("auth/unknown", "Something went wrong. Please try again.");
}

/**
 * Creates a new Firebase account and sends a verification email.
 * The new session is signed out immediately afterward — accounts
 * aren't usable for sign-in until the email is verified.
 */
export async function signup(email: string, password: string): Promise<User> {
  try {
    const credential = await createUserWithEmailAndPassword(auth, email, password);
    await sendVerificationEmail(credential.user);
    await signOut(auth);
    return credential.user;
  } catch (error) {
    throw toAuthError(error);
  }
}

export async function resetPassword(email: string): Promise<void> {
  try {
    await sendPasswordResetEmail(auth, email);
  } catch (error) {
    throw toAuthError(error);
  }
}

/**
 * Signs in with email/password. Throws `auth/email-not-verified` (and
 * signs the session back out) if the account hasn't confirmed its email yet,
 * so unverified users never reach authenticated pages.
 */
export async function login(email: string, password: string): Promise<User> {
  let user: User;

  try {
    const credential = await signInWithEmailAndPassword(auth, email, password);
    user = credential.user;
  } catch (error) {
    throw toAuthError(error);
  }

  if (!user.emailVerified) {
    try {
      await sendEmailVerification(user);
    } catch {
      // Non-fatal — likely Firebase's verification-email rate limit. The user
      // can request another one explicitly from the login screen.
    }
    await signOut(auth);
    throw new AuthError(
      "auth/email-not-verified",
      "Verify your email before signing in. We just sent a fresh verification link to your inbox."
    );
  }

  return user;
}

export async function loginWithGoogle(): Promise<User> {
  try {
    const credential = await signInWithPopup(auth, googleProvider);
    return credential.user;
  } catch (error) {
    throw toAuthError(error);
  }
}



/** Signs the current user out. */
export async function logout(): Promise<void> {
  try {
    await signOut(auth);
  } catch (error) {
    throw toAuthError(error);
  }
}

/** Sends (or resends) a verification email to the given Firebase user. */
export async function sendVerificationEmail(user: User): Promise<void> {
  try {
    await sendEmailVerification(user);
  } catch (error) {
    throw toAuthError(error);
  }
}
