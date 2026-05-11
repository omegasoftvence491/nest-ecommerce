import { Controller, Get, UseGuards } from '@nestjs/common';
import { UsersService } from './users.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { Roles } from '../auth/decorators/roles.decorator';
import { CurrentUser } from '../auth/decorators/current-user.decorator';
import type { AuthUser } from '../auth/interfaces/auth-user.interface';

@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @UseGuards(JwtAuthGuard)
  @Get('me')
  getMyProfile(@CurrentUser() user: AuthUser) {
    return this.usersService.getMyProfile(user.sub);
  }

  @UseGuards(JwtAuthGuard)
  @Roles('MANAGER', 'ADMIN', 'SUPPER_ADMIN')
  @Get('management')
  getUsersForManagement() {
    return this.usersService.getUsersForManagement();
  }

  @UseGuards(JwtAuthGuard)
  @Roles('ADMIN', 'SUPPER_ADMIN')
  @Get('admin-summary')
  getAdminSummary() {
    return this.usersService.getDashboardSummary();
  }

  @UseGuards(JwtAuthGuard)
  @Roles('SUPPER_ADMIN')
  @Get('super-admin')
  superAdminOnly() {
    return { message: 'SUPPER_ADMIN access granted' };
  }
}
