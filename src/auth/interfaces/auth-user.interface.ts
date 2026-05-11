import type { AppRole } from '../auth.constants';

export interface AuthUser {
  sub: string;
  email: string;
  role: AppRole;
  sid: string;
  type: 'access';
}

export interface RefreshTokenPayload {
  sub: string;
  email: string;
  role: AppRole;
  sid: string;
  st: string;
  type: 'refresh';
}

export interface GoogleAuthUser {
  email: string;
  name?: string;
  image?: string;
  providerId: 'google';
  providerAccountId: string;
  accessToken?: string;
  refreshToken?: string;
}
