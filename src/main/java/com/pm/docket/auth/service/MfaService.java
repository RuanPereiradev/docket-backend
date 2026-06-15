package com.pm.docket.auth.service;

import com.pm.docket.auth.domain.User;
import com.pm.docket.auth.dto.request.MfaConfirmRequest;
import com.pm.docket.auth.dto.response.MfaSetupResponse;
import com.pm.docket.auth.repository.UserRepository;
import com.pm.docket.auth.util.TotpUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

@Service
@RequiredArgsConstructor
public class MfaService {
    private final UserRepository userRepository;
    private final TotpUtil totpUtil;
    private final EncryptionService encryptionService;

    //1.MFA Setup
    //2. First time verification to confirm MFA
    //3. MFA Verification for Login

    public MfaSetupResponse setupMfa(String username) throws InvalidAlgorithmParameterException, NoSuchAlgorithmException, IllegalBlockSizeException, NoSuchAlgorithmException, BadPaddingException, InvalidKeyException, NoSuchPaddingException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with username: " + username));

        if (user.isMfaEnable()) {
            throw new IllegalStateException("MFA is already enabled for this user.");
        }

        String rawSecret = totpUtil.generateSecret();
        String encryptedSecret = encryptionService.encrypt(rawSecret);

        user.setMfaSecret(encryptedSecret);
        userRepository.save(user);

        String otpAuthUri = totpUtil.buildOptAuthUri(username, rawSecret);

        String qrCode = totpUtil.generateQrCodeBase64(otpAuthUri);

        return new MfaSetupResponse(
                rawSecret,
                otpAuthUri,
                qrCode
        );

    }
    public boolean confirmMfa(
            String username,
            MfaConfirmRequest confirmRequest){
        User user = userRepository.findByUsername(username)
                    .orElseThrow(() -> new UsernameNotFoundException("User not found with username: " + username));

        if(user.isMfaEnable()){
            throw new RuntimeException("MFA is already enabled for this user.");
        }

        if(user.getMfaSecret() == null){
            throw new RuntimeException("MFA secret is missing.");
        }

        String decryptedSecret = encryptionService.decrypt(user.getMfaSecret());

        if(!totpUtil.verifyCode(decryptedSecret, confirmRequest.code())){
            throw new RuntimeException("Invalid MFA code.");
        }

        user.setMfaEnable(true);
        userRepository.save(user);
        return true;
    }
}

