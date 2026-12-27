package com.iam.admin;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import com.iam.common.ApiError;
import com.iam.common.AuthorizationReadFailure;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.servlet.HandlerMapping;

@Order(0)
@RestControllerAdvice(assignableTypes = {AccountController.class, TenantController.class, MemberController.class, InvitationController.class,
        SubscribedProductController.class, ProductController.class, ClientController.class, AuditController.class, KeyController.class})
class AdminJson {
    static final String TYPE = MediaType.APPLICATION_JSON_VALUE;
    private static final Logger log = LoggerFactory.getLogger(AdminJson.class);
    private final ContentNegotiationManager negotiation;

    AdminJson(ContentNegotiationManager negotiation) {
        this.negotiation = negotiation;
    }

    // MVC 在调用控制器前执行此检查。仅检查声明 JSON 的映射，204 操作无需协商正文。
    @ModelAttribute
    void requireWritableResponse(ServletWebRequest request) throws HttpMediaTypeNotAcceptableException {
        Object produces = request.getRequest().getAttribute(HandlerMapping.PRODUCIBLE_MEDIA_TYPES_ATTRIBUTE);
        if (!(produces instanceof Set<?> types) || !types.contains(MediaType.APPLICATION_JSON)) {
            return;
        }
        for (MediaType type : negotiation.resolveMediaTypes(request)) {
            if (type.isCompatibleWith(MediaType.APPLICATION_JSON) && type.getQualityValue() > 0
                    && (type.getCharset() == null || StandardCharsets.UTF_8.equals(type.getCharset()))) {
                return;
            }
        }
        throw new HttpMediaTypeNotAcceptableException(List.of(MediaType.APPLICATION_JSON));
    }

    @ExceptionHandler({AuthorizationReadFailure.class, DataAccessException.class, TransactionException.class})
    ResponseEntity<ApiError> transactionFailure(Exception failure, HttpServletRequest request) {
        var requestId = GlobalExceptionHandler.requestId(request);
        // 回滚失败时原查询异常由 Spring 单独保留。不能把提交阶段的连接异常当成授权失败。
        if (failure instanceof AuthorizationReadFailure || failure instanceof CannotCreateTransactionException
                || failure instanceof TransactionSystemException transaction
                && transaction.getApplicationException() instanceof AuthorizationReadFailure) {
            var code = ErrorCode.AUTH_STATE_UNAVAILABLE;
            log.warn("Admin authorization unavailable for request {}", requestId);
            return ResponseEntity.status(code.status()).contentType(MediaType.APPLICATION_JSON)
                    .cacheControl(CacheControl.noStore())
                    .body(new ApiError(code.name(), code.message(), requestId, null, null));
        }
        log.error("Admin transaction failed for request {}", requestId);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noStore())
                .body(new ApiError("INTERNAL_ERROR", "操作结果未确认，请先核实状态", requestId, null, null));
    }

    static <T> ResponseEntity<T> ok(T result) {
        // 多个候选时避免写出阶段重新选中不兼容的字符集。
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(result);
    }
}
