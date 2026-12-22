package com.iam.common;

import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.BindException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@RestControllerAdvice
public class GlobalExceptionHandler {
    private static final Logger LOG = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final String REQUEST_ID = GlobalExceptionHandler.class.getName() + ".requestId";

    /** 审计和异常响应复用服务端生成的 ID，不回显客户端输入。 */
    public static UUID requestId(HttpServletRequest request) {
        if (request.getAttribute(REQUEST_ID) == null) {
            request.setAttribute(REQUEST_ID, UUID.randomUUID());
        }
        return (UUID) request.getAttribute(REQUEST_ID);
    }

    // 路由匹配失败时控制器尚未选定，错误写出仍须遵循安全链指定的 JSON 类型。
    private static ResponseEntity.BodyBuilder errorResponse(HttpStatusCode status, HttpServletRequest request) {
        var response = ResponseEntity.status(status).cacheControl(CacheControl.noStore());
        if (MediaType.APPLICATION_JSON.equals(request.getAttribute(ApiError.class.getName()))) {
            response.contentType(MediaType.APPLICATION_JSON);
        }
        return response;
    }

    @ExceptionHandler(BusinessException.class)
    ResponseEntity<ApiError> business(BusinessException failure, HttpServletRequest request) {
        var response = errorResponse(failure.code().status(), request);
        if (failure.retryAfter() != null) {
            response.header(HttpHeaders.RETRY_AFTER, failure.retryAfter().toString());
        }
        return response.body(ApiError.of(failure, requestId(request)));
    }

    @ExceptionHandler({BindException.class, ConstraintViolationException.class,
            HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    ResponseEntity<ApiError> invalidInput(HttpServletRequest request) {
        return business(new BusinessException(ErrorCode.INVALID_REQUEST), request);
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiError> handle(Exception failure, HttpServletRequest request) {
        if (failure instanceof AccessDeniedException) {
            return business(new BusinessException(ErrorCode.ACCESS_DENIED), request);
        }
        if (failure instanceof AuthenticationException) {
            return business(new BusinessException(ErrorCode.INVALID_CREDENTIALS), request);
        }
        if (failure instanceof ErrorResponse error && error.getStatusCode().is4xxClientError()) {
            HttpStatusCode status = error.getStatusCode();
            if (status.value() == 429) {
                return business(rateLimit(error.getHeaders()), request);
            }
            ErrorCode code = switch (status.value()) {
                case 401 -> ErrorCode.INVALID_CREDENTIALS;
                case 403 -> ErrorCode.ACCESS_DENIED;
                case 404 -> ErrorCode.NOT_FOUND;
                case 409 -> ErrorCode.RESOURCE_CONFLICT;
                default -> ErrorCode.INVALID_REQUEST;
            };
            var response = errorResponse(status, request);
            if (!error.getHeaders().getAllow().isEmpty()) {
                response.allow(error.getHeaders().getAllow().toArray(HttpMethod[]::new));
            }
            return response.body(ApiError.of(new BusinessException(code), requestId(request)));
        }

        UUID id = requestId(request);
        LOG.error("Unhandled request {}", id, failure);
        return errorResponse(HttpStatus.INTERNAL_SERVER_ERROR, request)
                .body(new ApiError("INTERNAL_ERROR", "服务暂时异常，请稍后重试", id, null, null));
    }

    private static BusinessException rateLimit(HttpHeaders headers) {
        try {
            return BusinessException.rateLimited(Long.parseLong(headers.getFirst(HttpHeaders.RETRY_AFTER)));
        } catch (IllegalArgumentException invalidHeader) {
            // 第三方 MVC 异常未提供合法秒数时使用契约最小值。
            return BusinessException.rateLimited(1);
        }
    }
}
