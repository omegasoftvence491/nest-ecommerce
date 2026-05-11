import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { map, Observable } from 'rxjs';
import {
  ApiResponse,
  ResponsePayload,
} from '../interfaces/api-response.interface';
import { RESPONSE_MESSAGE_KEY } from '../decorators/response-message.decorator';

@Injectable()
export class ResponseInterceptor<T>
  implements NestInterceptor<T, ApiResponse<unknown>>
{
  constructor(private readonly reflector: Reflector) {}

  intercept(
    context: ExecutionContext,
    next: CallHandler<T>,
  ): Observable<ApiResponse<unknown>> {
    return next.handle().pipe(
      map((responseData: T) => {
        const http = context.switchToHttp();
        const res = http.getResponse<{ statusCode: number }>();
        const statusCode = res.statusCode;

        if (this.isAlreadyWrapped(responseData)) {
          return responseData as unknown as ApiResponse<unknown>;
        }

        const messageFromDecorator = this.reflector.getAllAndOverride<string>(
          RESPONSE_MESSAGE_KEY,
          [context.getHandler(), context.getClass()],
        );

        const payload = this.asPayload(responseData);

        return {
          statusCode: payload.statusCode ?? statusCode,
          success:
            payload.success ??
            (statusCode >= 200 && statusCode < 400),
          message: payload.message ?? messageFromDecorator ?? 'Success',
          meta: payload.meta,
          data: payload.data,
        };
      }),
    );
  }

  private isAlreadyWrapped(data: unknown): boolean {
    if (!data || typeof data !== 'object') {
      return false;
    }

    const candidate = data as Partial<ApiResponse<unknown>>;
    return (
      typeof candidate.statusCode === 'number' &&
      typeof candidate.success === 'boolean' &&
      typeof candidate.message === 'string' &&
      Object.prototype.hasOwnProperty.call(candidate, 'data')
    );
  }

  private asPayload(data: T): ResponsePayload<unknown> {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return { data };
    }

    const candidate = data as Record<string, unknown>;
    if (Object.prototype.hasOwnProperty.call(candidate, 'data')) {
      return {
        data: candidate.data,
        message:
          typeof candidate.message === 'string' ? candidate.message : undefined,
        meta: candidate.meta as ResponsePayload<unknown>['meta'],
        success:
          typeof candidate.success === 'boolean' ? candidate.success : undefined,
        statusCode:
          typeof candidate.statusCode === 'number'
            ? candidate.statusCode
            : undefined,
      };
    }

    return { data };
  }
}
