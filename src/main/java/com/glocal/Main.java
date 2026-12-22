package com.glocal;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.nio.file.Files;
import java.nio.file.Paths;

public class Main {

    private static final Logger logger = LogManager.getLogger(Main.class.getName());

    public static void main(String[] args) {

        //Absolute path to payload
        String payloadFileName = "/src/main/resources/requestpayload.json";

        //Absolute path to PayGlocal public key this should have been downloaded from gcc
        String publicKeyFilePath = "/path/to/<payglocal-public-key>.pem";

        //key id of public key
        String publicKeyId = "<KID-OF-PAYGLOCAL-PUBLIC-KEY>";

        //Absolute path to your private key this should have been downloaded from gcc
        String privateKeyFilePath = "/path/to/<your-private-key>.pem";

        //key id of private key
        String privateKeyId = "<KID-OF-YOUR-PRIVATE-KEY>";

        //merchant id assigned to you from payglocal
        String merchantId = "nihaluat12";

        //this is for status check , please replace <TXN-GID> with the GID you get in /initiate API
        String statusPayload = "/gl/v1/payments/<TXN-GID>/status";

        try {
            String jsonPayload = new String(Files.readAllBytes(Paths.get(payloadFileName)));
            // compact (single line) json string of the payload
            String payload = new ObjectMapper().readTree(jsonPayload).toString();

            String jweToken = JWE.encrypt(payload, PemFileReader.getPublicKey(publicKeyFilePath), publicKeyId, merchantId);
            logger.info("Successfully create JWE token");
            logger.info("JWE token for transaction = {}", jweToken);

            String jwsToken = JWS.sign(jweToken, PemFileReader.getPrivateKey(privateKeyFilePath), privateKeyId, merchantId);
            logger.info("Successfully create JWS token");
            logger.info("JWS token for transaction = {}", jwsToken);

            // for status service payload = requestUri
            String jwsTokenStatus = JWS.sign(statusPayload, PemFileReader.getPrivateKey(privateKeyFilePath), privateKeyId, merchantId);
            logger.info("JWS token for Status call = {}", jwsTokenStatus);
        }catch (Exception e){
            logger.error("Error wile creating jwe/jws token", e);
        }
    }
}
