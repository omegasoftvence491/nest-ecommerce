import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { AuthService } from './auth.service';
import { RegisterDto } from './dto/register.dto';
import { LocalAuthGuard } from './guards/local-auth.guard';
import { RefreshTokenDto } from './dto/refresh-token.dto';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { CurrentUser } from './decorators/current-user.decorator';
import type { AuthUser, GoogleAuthUser } from './interfaces/auth-user.interface';
import { GoogleAuthGuard } from './guards/google-auth.guard';
import type { User } from '../generated/prisma/client.js';
import { LoginDto } from './dto/login.dto';

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('register')
  async register(
    @Body() dto: RegisterDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const authResponse = await this.authService.register(dto, this.extractMeta(req));
    this.setRefreshCookie(res, authResponse.refreshToken);

    return {
      accessToken: authResponse.accessToken,
      sessionId: authResponse.sessionId,
      user: authResponse.user,
    };
  }

  @UseGuards(LocalAuthGuard)
  @Post('login')
  @HttpCode(HttpStatus.OK)
  async login(
    @Body() _dto: LoginDto,
    @Req() req: Request & { user: User },
    @Res({ passthrough: true }) res: Response,
  ) {
    const authResponse = await this.authService.login(req.user, this.extractMeta(req));
    this.setRefreshCookie(res, authResponse.refreshToken);

    return {
      accessToken: authResponse.accessToken,
      sessionId: authResponse.sessionId,
      user: authResponse.user,
    };
  }

  @UseGuards(GoogleAuthGuard)
  @Get('google')
  async googleAuth() {
    return;
  }

  @UseGuards(GoogleAuthGuard)
  @Get('google/callback')
  async googleCallback(
    @Req() req: Request & { user: GoogleAuthUser },
    @Res({ passthrough: true }) res: Response,
  ) {
    const authResponse = await this.authService.loginWithGoogle(req.user, this.extractMeta(req));
    this.setRefreshCookie(res, authResponse.refreshToken);

    return {
      accessToken: authResponse.accessToken,
      sessionId: authResponse.sessionId,
      user: authResponse.user,
    };
  }

  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  async refreshTokens(
    @Body() dto: RefreshTokenDto,
    @Req() req: Request & { cookies?: Record<string, string> },
    @Res({ passthrough: true }) res: Response,
  ) {
    const cookieName = this.authService.getRefreshCookieName();
    const refreshToken = dto.refreshToken ?? req.cookies?.[cookieName];

    if (!refreshToken) {
      throw new UnauthorizedException('Refresh token not found');
    }

    const authResponse = await this.authService.refreshTokens(refreshToken, this.extractMeta(req));
    this.setRefreshCookie(res, authResponse.refreshToken);

    return {
      accessToken: authResponse.accessToken,
      sessionId: authResponse.sessionId,
      user: authResponse.user,
    };
  }

  @UseGuards(JwtAuthGuard)
  @Post('logout')
  @HttpCode(HttpStatus.OK)
  async logout(
    @CurrentUser() user: AuthUser,
    @Res({ passthrough: true }) res: Response,
  ) {
    await this.authService.logout(user.sub, user.sid);
    this.clearRefreshCookie(res);
    return { message: 'Logged out successfully' };
  }

  @UseGuards(JwtAuthGuard)
  @Post('logout-all')
  @HttpCode(HttpStatus.OK)
  async logoutAll(
    @CurrentUser() user: AuthUser,
    @Res({ passthrough: true }) res: Response,
  ) {
    await this.authService.logoutAll(user.sub);
    this.clearRefreshCookie(res);
    return { message: 'Logged out from all sessions' };
  }

  @UseGuards(JwtAuthGuard)
  @Get('me')
  async me(@CurrentUser() user: AuthUser) {
    return this.authService.me(user.sub);
  }

  private extractMeta(req: Request) {
    const forwardedFor = req.headers['x-forwarded-for'];
    const ipAddress =
      typeof forwardedFor === 'string'
        ? forwardedFor.split(',')[0]?.trim()
        : req.ip;

    return {
      ipAddress,
      userAgent: req.headers['user-agent'],
    };
  }

  private setRefreshCookie(res: Response, refreshToken: string) {
    res.cookie(
      this.authService.getRefreshCookieName(),
      refreshToken,
      this.authService.getRefreshCookieOptions(),
    );
  }

  private clearRefreshCookie(res: Response) {
    res.clearCookie(
      this.authService.getRefreshCookieName(),
      this.authService.getRefreshCookieOptions(),
    );
  }
}
