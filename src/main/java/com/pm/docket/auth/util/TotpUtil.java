package com.pm.docket.auth.util;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Component
public class TotpUtil {

    private final GoogleAuthenticator gAuth = new GoogleAuthenticator();

    @Value("${mfa.app.name}")
    private String appName;

    //1. Generate the secret key
    public String generateSecret(){
        return gAuth.createCredentials().getKey();
    }

    //2. Build the otpauth URI
    public String buildOptAuthUri(String username, String secret){
        // otpauth://totp/<NAME_OF_THE_APP>:<USER_NAME>?secret=<SECRET>
        return String.format(
                "otpauth://totp/%s:%s?secret=%s",
                URLEncoder.encode(appName, StandardCharsets.UTF_8),
                URLEncoder.encode(username, StandardCharsets.UTF_8),
                URLEncoder.encode(secret, StandardCharsets.UTF_8)
        );
    }
    //3. Generate the QR code
    public String generateQrCodeBase64(String optAuthUri){
        try{
            QRCodeWriter writer = new QRCodeWriter();
            BitMatrix bitMatrix = writer.encode(
                    optAuthUri,
                    BarcodeFormat.QR_CODE,
                    200,
                    200
            );
            ByteArrayOutputStream pngOutputStream = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(bitMatrix, "PNG", pngOutputStream);

            return "data:image/png;base64," + Base64.getEncoder().encodeToString(pngOutputStream.toByteArray());
        } catch (Exception e) {
            throw new RuntimeException("QR code generation failed", e);
        }
    }

    public boolean verifyCode(String secret, String codeStr){
        int code = Integer.parseInt(codeStr);
        return gAuth.authorize(secret, code);
    }
}

