import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PassportStrategy } from '@nestjs/passport';
import {
  Profile,
  Strategy,
  StrategyOptions,
  VerifyCallback,
} from 'passport-google-oauth20';
import type { GoogleAuthUser } from '../interfaces/auth-user.interface';

@Injectable()
export class GoogleStrategy extends PassportStrategy(Strategy, 'google') {
  constructor(configService: ConfigService) {
    const options: StrategyOptions = {
      clientID: configService.get<string>('GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_ID_NOT_SET'),
      clientSecret: configService.get<string>(
        'GOOGLE_CLIENT_SECRET',
        'GOOGLE_CLIENT_SECRET_NOT_SET',
      ),
      callbackURL: configService.get<string>('GOOGLE_CALLBACK_URL', '/auth/google/callback'),
      scope: ['profile', 'email'],
    };
    super(options);
  }

  validate(
    accessToken: string,
    refreshToken: string,
    profile: Profile,
    done: VerifyCallback,
  ): void {
    const email = profile.emails?.[0]?.value;

    const payload: GoogleAuthUser = {
      providerId: 'google',
      providerAccountId: profile.id,
      email: email ?? '',
      name: profile.displayName,
      image: profile.photos?.[0]?.value,
      accessToken,
      refreshToken,
    };

    done(null, payload);
  }
}
