import {
  BadRequestException,
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { UserStatus, type User } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service';
import * as bcrypt from 'bcrypt';
import { randomUUID } from 'node:crypto';
import { APP_ROLES, REFRESH_TOKEN_COOKIE_NAME, type AppRole } from './auth.constants';
import type { GoogleAuthUser, RefreshTokenPayload } from './interfaces/auth-user.interface';

type RequestMeta = {
  ipAddress?: string;
  userAgent?: string;
};

type LocalUserWithCredential = User & {
  credential: {
    passwordHash: string;
  } | null;
};

type SafeUser = Pick<User, 'id' | 'email' | 'name' | 'image' | 'role' | 'emailVerified' | 'status'>;

type AuthTokenResponse = {
  accessToken: string;
  refreshToken: string;
  sessionId: string;
  refreshTokenExpiresAt: Date;
  user: SafeUser;
};

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {}

  async register(dto: { email: string; password: string; name?: string }, meta: RequestMeta = {}) {
    const email = dto.email.toLowerCase().trim();

    const existingUser = await this.prisma.user.findUnique({
      where: { email },
      include: { credential: true },
    });

    if (existingUser?.credential) {
      throw new ConflictException('User already exists with email and password');
    }

    const passwordHash = await bcrypt.hash(dto.password, 12);

    const user =  await this.prisma.user.create({
          data: {
            email,
            name: dto.name,
            credential: { create: { passwordHash } },
          },
        });

    return this.createAuthResponse(user, meta);
  }

  async validateLocalUser(email: string, password: string): Promise<User | null> {
    const user = (await this.prisma.user.findUnique({
      where: { email: email.toLowerCase().trim() },
      include: { credential: true },
    })) as LocalUserWithCredential | null;

    if (!user || user.status !== UserStatus.ACTIVE || !user.credential?.passwordHash) {
      return null;
    }

    const isPasswordMatch = await bcrypt.compare(password, user.credential.passwordHash);
    if (!isPasswordMatch) {
      return null;
    }

    return user;
  }

  async login(localUser: User, meta: RequestMeta = {}) {
    if (localUser.status !== UserStatus.ACTIVE) {
      throw new UnauthorizedException('User account is not active');
    }

    return this.createAuthResponse(localUser, meta);
  }

  async loginWithGoogle(googleUser: GoogleAuthUser, meta: RequestMeta = {}) {
    if (!googleUser.email) {
      throw new BadRequestException('Google account does not provide an email');
    }

    const email = googleUser.email.toLowerCase().trim();

    const existingAccount = await this.prisma.account.findUnique({
      where: {
        providerId_providerAccountId: {
          providerId: 'google',
          providerAccountId: googleUser.providerAccountId,
        },
      },
      include: { user: true },
    });

    let user: User | null = existingAccount?.user ?? null;

    if (!user) {
      user = await this.prisma.user.findUnique({ where: { email } });
    }

    if (!user) {
      user = await this.prisma.user.create({
        data: {
          email,
          name: googleUser.name,
          image: googleUser.image,
          emailVerified: true,
        },
      });
    }

    if (user.status !== UserStatus.ACTIVE) {
      throw new UnauthorizedException('User account is not active');
    }

    await this.prisma.account.upsert({
      where: {
        providerId_providerAccountId: {
          providerId: 'google',
          providerAccountId: googleUser.providerAccountId,
        },
      },
      create: {
        userId: user.id,
        providerId: 'google',
        providerAccountId: googleUser.providerAccountId,
        accessToken: googleUser.accessToken,
        refreshToken: googleUser.refreshToken,
      },
      update: {
        userId: user.id,
        accessToken: googleUser.accessToken,
        refreshToken: googleUser.refreshToken,
      },
    });

    return this.createAuthResponse(user, meta);
  }

  async refreshTokens(refreshToken: string, meta: RequestMeta = {}) {
    const payload = await this.verifyRefreshToken(refreshToken);

    const session = await this.prisma.session.findUnique({
      where: { id: payload.sid },
      include: { user: true },
    });

    if (!session || session.token !== payload.st || session.expiresAt <= new Date()) {
      throw new UnauthorizedException('Session expired or invalid');
    }

    if (session.user.status !== UserStatus.ACTIVE) {
      throw new UnauthorizedException('User account is not active');
    }

    const rotatedSessionToken = randomUUID();
    const refreshTokenExpiresAt = this.getRefreshTokenExpiryDate();

    const updatedSession = await this.prisma.session.update({
      where: { id: session.id },
      data: {
        token: rotatedSessionToken,
        expiresAt: refreshTokenExpiresAt,
        ipAddress: meta.ipAddress ?? session.ipAddress,
        userAgent: meta.userAgent ?? session.userAgent,
      },
    });

    const normalizedRole = this.normalizeRole(session.user.role);
    const accessToken = await this.jwtService.signAsync(
      {
        sub: session.user.id,
        email: session.user.email,
        role: normalizedRole,
        sid: session.id,
        type: 'access',
      },
      {
        secret: this.getAccessTokenSecret(),
        expiresIn: this.getAccessTokenExpiresInSeconds(),
      },
    );

    const newRefreshToken = await this.jwtService.signAsync(
      {
        sub: session.user.id,
        email: session.user.email,
        role: normalizedRole,
        sid: session.id,
        st: updatedSession.token,
        type: 'refresh',
      },
      {
        secret: this.getRefreshTokenSecret(),
        expiresIn: this.getRefreshTokenExpiresInSeconds(),
      },
    );

    return {
      accessToken,
      refreshToken: newRefreshToken,
      sessionId: session.id,
      refreshTokenExpiresAt,
      user: this.toSafeUser(session.user),
    };
  }

  async logout(userId: string, sessionId: string) {
    await this.prisma.session.deleteMany({
      where: {
        id: sessionId,
        userId,
      },
    });
  }

  async logoutAll(userId: string) {
    await this.prisma.session.deleteMany({
      where: { userId },
    });
  }

  async me(userId: string) {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw new UnauthorizedException('User not found');
    }
    return this.toSafeUser(user);
  }

  getRefreshCookieOptions() {
    return {
      httpOnly: true,
      sameSite: 'lax' as const,
      secure: this.configService.get<string>('NODE_ENV') === 'production',
      path: '/auth',
    };
  }

  getRefreshCookieName() {
    return REFRESH_TOKEN_COOKIE_NAME;
  }

  private async createAuthResponse(user: User, meta: RequestMeta): Promise<AuthTokenResponse> {
    const refreshTokenExpiresAt = this.getRefreshTokenExpiryDate();
    const session = await this.prisma.session.create({
      data: {
        userId: user.id,
        token: randomUUID(),
        expiresAt: refreshTokenExpiresAt,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
      },
    });

    const normalizedRole = this.normalizeRole(user.role);

    const accessToken = await this.jwtService.signAsync(
      {
        sub: user.id,
        email: user.email,
        role: normalizedRole,
        sid: session.id,
        type: 'access',
      },
      {
        secret: this.getAccessTokenSecret(),
        expiresIn: this.getAccessTokenExpiresInSeconds(),
      },
    );

    const refreshToken = await this.jwtService.signAsync(
      {
        sub: user.id,
        email: user.email,
        role: normalizedRole,
        sid: session.id,
        st: session.token,
        type: 'refresh',
      },
      {
        secret: this.getRefreshTokenSecret(),
        expiresIn: this.getRefreshTokenExpiresInSeconds(),
      },
    );

    await this.prisma.user.update({
      where: { id: user.id },
      data: {
        lastLoginAt: new Date(),
        lastIp: meta.ipAddress,
        userAgent: meta.userAgent,
      },
    });

    return {
      accessToken,
      refreshToken,
      sessionId: session.id,
      refreshTokenExpiresAt,
      user: this.toSafeUser(user),
    };
  }

  private async verifyRefreshToken(refreshToken: string): Promise<RefreshTokenPayload> {
    try {
      const payload = await this.jwtService.verifyAsync<RefreshTokenPayload>(refreshToken, {
        secret: this.getRefreshTokenSecret(),
      });

      if (payload.type !== 'refresh' || !payload.sid || !payload.st) {
        throw new UnauthorizedException('Invalid refresh token');
      }

      return payload;
    } catch {
      throw new UnauthorizedException('Invalid or expired refresh token');
    }
  }

  private toSafeUser(user: User): SafeUser {
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      image: user.image,
      role: user.role,
      emailVerified: user.emailVerified,
      status: user.status,
    };
  }

  private normalizeRole(role: string): AppRole {
    if (APP_ROLES.includes(role as AppRole)) {
      return role as AppRole;
    }
    return 'USER';
  }

  private getAccessTokenSecret() {
    return this.configService.get<string>('JWT_ACCESS_SECRET', 'access-secret');
  }

  private getRefreshTokenSecret() {
    return this.configService.get<string>('JWT_REFRESH_SECRET', 'refresh-secret');
  }

  private getAccessTokenExpiresIn() {
    return this.configService.get<string>('JWT_ACCESS_EXPIRES_IN', '15m');
  }

  private getRefreshTokenExpiresIn() {
    return this.configService.get<string>('JWT_REFRESH_EXPIRES_IN', '7d');
  }

  private getAccessTokenExpiresInSeconds() {
    return Math.floor(
      this.parseDurationToMs(this.getAccessTokenExpiresIn(), 15 * 60 * 1000) / 1000,
    );
  }

  private getRefreshTokenExpiresInSeconds() {
    return Math.floor(
      this.parseDurationToMs(this.getRefreshTokenExpiresIn(), 7 * 24 * 60 * 60 * 1000) / 1000,
    );
  }

  private getRefreshTokenExpiryDate() {
    return new Date(Date.now() + this.parseDurationToMs(this.getRefreshTokenExpiresIn(), 7 * 24 * 60 * 60 * 1000));
  }

  private parseDurationToMs(value: string, fallbackMs: number): number {
    const normalized = value.trim().toLowerCase();

    const numeric = Number(normalized);
    if (!Number.isNaN(numeric)) {
      return numeric * 1000;
    }

    const match = normalized.match(/^(\d+)(s|m|h|d)$/);
    if (!match) {
      return fallbackMs;
    }

    const amount = Number(match[1]);
    const unit = match[2];

    switch (unit) {
      case 's':
        return amount * 1000;
      case 'm':
        return amount * 60 * 1000;
      case 'h':
        return amount * 60 * 60 * 1000;
      case 'd':
        return amount * 24 * 60 * 60 * 1000;
      default:
        return fallbackMs;
    }
  }
}
