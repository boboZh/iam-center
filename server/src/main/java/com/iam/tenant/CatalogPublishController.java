package com.iam.tenant;

import java.io.IOException;
import java.util.UUID;

import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.InternalJson;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.rbac.catalog.CatalogManifest;
import com.iam.rbac.catalog.CatalogPublisher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
public class CatalogPublishController {
    static final String PATH = "/internal/publisher/v2/products/{product_id}/catalog";
    private final CatalogPublisher catalog;
    private final ContentNegotiationManager negotiation;

    public CatalogPublishController(CatalogPublisher catalog, ContentNegotiationManager negotiation) {
        this.catalog = catalog;
        this.negotiation = negotiation;
    }

    @PutMapping(value = PATH, consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> publish(@AuthenticationPrincipal MemberServiceIdentity.Caller caller,
            @PathVariable("product_id") String productId, HttpServletRequest request, HttpServletResponse response)
            throws IOException, org.springframework.web.HttpMediaTypeNotAcceptableException {
        if (caller == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        var keys = request.getHeaders("Idempotency-Key");
        UUID key = keys.hasMoreElements() ? InternalJson.parseId(keys.nextElement()) : null;
        UUID product = InternalJson.parseId(productId);
        if (key == null || keys.hasMoreElements() || product == null
                || !InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType()))) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        InternalJson.prepareResponse(negotiation, new ServletWebRequest(request), response);
        var manifest = CatalogManifest.parse(request.getInputStream());
        var receipt = catalog.publish(caller.serviceId(), caller.productCode(), product, key,
                GlobalExceptionHandler.requestId(request), manifest);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(receipt);
    }

    @ExceptionHandler(CommandConflict.class)
    ResponseEntity<ApiError> conflict(CommandConflict failure, HttpServletRequest request) {
        return ResponseEntity.status(409).cacheControl(CacheControl.noStore()).body(new ApiError(
                failure.code().name(), "目录版本或请求已冲突", GlobalExceptionHandler.requestId(request), null, null));
    }
}
