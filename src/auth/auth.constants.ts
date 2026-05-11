export const REFRESH_TOKEN_COOKIE_NAME = 'refresh_token';

export const APP_ROLES = ['USER', 'MANAGER', 'ADMIN', 'SUPPER_ADMIN'] as const;

export type AppRole = (typeof APP_ROLES)[number];

export const ROLE_HIERARCHY: Record<AppRole, number> = {
  USER: 1,
  MANAGER: 2,
  ADMIN: 3,
  SUPPER_ADMIN: 4,
};
