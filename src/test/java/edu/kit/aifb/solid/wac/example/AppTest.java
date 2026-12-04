package edu.kit.aifb.solid.wac.example;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.DatasetFactory;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFDataMgr;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import org.junit.BeforeClass;
import org.junit.Test;

import edu.kit.aifb.solid.wac.AccessMode;
import edu.kit.aifb.solid.wac.AccessPrivileges;
import edu.kit.aifb.solid.wac.AuthorizationEvaluator;
import edu.kit.aifb.solid.wac.WacMapping;

/**
 *
 * @author ik1533
 */
public class AppTest {

    private static final String GET = "GET";
    private static final String HEAD = "HEAD";
    private static final String POST = "POST";
    private static final String PATCH = "PATCH";
    private static final String PUT = "PUT";
    private static final String DELETE = "DELETE";

    private static final Pattern WAC_ALLOW_PARAM = Pattern.compile("([A-Za-z]+)\\s*=\\s*\"([^\"]*)\"");

    private static String address;
    private static String webid;
    private static String otherWebid;
    private static String group;

    // Matrix 1: single-resource CRUD (parent `address` has no ACL)
    private static String publicReadRes;
    private static String publicReadAcl;
    private static String authenticatedWriteRes;
    private static String authenticatedWriteAcl;
    private static String groupAppendRes;
    private static String groupAppendAcl;
    private static String agentControlRes;
    private static String agentControlAcl;
    private static String noAclFoundRes;
    private static String nonExistentWriteNoParentAclRes;

    // Matrix 2 & 3: container-dependent CRUD
    private static String containerRead;
    private static String containerReadAcl;
    private static String containerReadExistingWriteRes;
    private static String containerReadExistingWriteAcl;
    private static String containerReadNewWriteRes;
    private static String containerReadNewAppendRes;
    private static String containerReadChildNoOwnAclRes;

    private static String containerAppend;
    private static String containerAppendAcl;
    private static String containerAppendNewInheritedRes;
    private static String containerAppendNewExplicitWriteRes;
    private static String containerAppendExistingExplicitWriteRes;

    private static String containerWrite;
    private static String containerWriteAcl;
    private static String containerWriteNewInheritedRes;
    private static String containerWriteExistingInheritedRes;
    private static String containerWriteExistingExplicitWriteRes;
    private static String containerWriteShadowReadRes;
    private static String containerWriteShadowReadAcl;
    private static String containerWriteShadowAppendRes;

    // Matrix 4: inheritance boundaries
    private static String containerInheritedRead;
    private static String containerInheritedReadAcl;
    private static String containerInheritedControl;
    private static String containerInheritedControlAcl;

    // PATCH bodies
    private static String patchInsertDelete;
    private static String patchInsert;
    private static String patchDelete;

    private static WacMapping envResourceAclMap;
    private static Map<String, Dataset> envResourceMap;
    private static AuthorizationEvaluator evaluator;

    private static void putResource(String uri, String ttl) {
        Dataset ds = DatasetFactory.create();
        if (ttl != null && !ttl.isEmpty()) {
            Model model = ds.getDefaultModel();
            InputStream stream = new ByteArrayInputStream(ttl.getBytes(StandardCharsets.UTF_8));
            RDFDataMgr.read(model, stream, uri, Lang.TTL);
        }
        envResourceMap.put(uri, ds);
    }

    private static void putEmptyResource(String uri) {
        putResource(uri, null);
    }

    private static Map<String, Set<String>> parseWacAllow(String header) {
        Map<String, Set<String>> result = new HashMap<>();
        if (header == null || header.isBlank()) {
            return result;
        }
        Matcher matcher = WAC_ALLOW_PARAM.matcher(header);
        while (matcher.find()) {
            String groupName = matcher.group(1);
            String modesStr = matcher.group(2).trim();
            Set<String> modes = modesStr.isEmpty()
                    ? Collections.emptySet()
                    : new HashSet<>(Arrays.asList(modesStr.split("\\s+")));
            result.put(groupName, modes);
        }
        return result;
    }

    private static Set<String> modes(String... values) {
        return new HashSet<>(Arrays.asList(values));
    }

    @BeforeClass
    public static void setUp() {
        envResourceMap = new HashMap<>();
        envResourceAclMap = new WacMapping() {
            static final String ACL_SUFFIX = ".acl";

            @Override
            public String getAcl(String resource) {
                String res = resource.split("#")[0];
                return res.endsWith(ACL_SUFFIX) ? res : res + ACL_SUFFIX;
            }

            @Override
            public String getResource(String acl) {
                return acl.endsWith(ACL_SUFFIX)
                        ? acl.substring(0, acl.length() - ACL_SUFFIX.length())
                        : acl;
            }
        };

        address = "http://example.org/test/";
        putEmptyResource(address);

        webid = address + "webid";
        otherWebid = address + "otherWebid";

        group = address + "group";
        putResource(group, String.format(
                """
                            @prefix vcard: <http://www.w3.org/2006/vcard/ns#> .
                            <%s#1> a vcard:Group ;
                                vcard:hasMember <%s> .
                        """, group, webid));

        /*
         * Matrix 1: single-resource fixtures (existing resources, no parent ACL)
         */
        publicReadRes = address + "testPublicAccessRead";
        publicReadAcl = publicReadRes + ".acl";
        putEmptyResource(publicReadRes);
        putResource(publicReadAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            @prefix foaf: <http://xmlns.com/foaf/0.1/> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass foaf:Agent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Read .
                        """, publicReadRes));

        authenticatedWriteRes = address + "testAuthenticatedAccessWrite";
        authenticatedWriteAcl = authenticatedWriteRes + ".acl";
        putEmptyResource(authenticatedWriteRes);
        putResource(authenticatedWriteAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, authenticatedWriteRes));

        groupAppendRes = address + "testAgentGroupAccessAppend";
        groupAppendAcl = groupAppendRes + ".acl";
        putEmptyResource(groupAppendRes);
        putResource(groupAppendAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#nohit> a acl:Authorization ;
                                acl:agentGroup <%s#0>, <%sother#0> ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Append .
                            <#auth> a acl:Authorization ;
                                acl:agentGroup <%sother#0>, <%s#1> ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Append .
                        """, group, address, groupAppendRes, address, group, groupAppendRes));

        agentControlRes = address + "testAgentAccessControl";
        agentControlAcl = agentControlRes + ".acl";
        putEmptyResource(agentControlRes);
        putResource(agentControlAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agent <%s> ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Control .
                        """, webid, agentControlRes));

        noAclFoundRes = address + "someContainer/someFile";
        putEmptyResource(address + "someContainer/");
        putEmptyResource(noAclFoundRes);

        // Non-existent resource with explicit Write ACL, parent `address` has no ACL
        nonExistentWriteNoParentAclRes = address + "nonExistentWriteNoParentAcl";
        putResource(nonExistentWriteNoParentAclRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, nonExistentWriteNoParentAclRes));

        /*
         * Matrix 2 & 3: containerRead/ (acl:Read on container only, no acl:default)
         */
        containerRead = address + "containerRead/";
        containerReadAcl = containerRead + ".acl";
        putEmptyResource(containerRead);
        putResource(containerReadAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            @prefix foaf: <http://xmlns.com/foaf/0.1/> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass foaf:Agent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Read .
                        """, containerRead));

        containerReadExistingWriteRes = containerRead + "existingWrite";
        containerReadExistingWriteAcl = containerReadExistingWriteRes + ".acl";
        putEmptyResource(containerReadExistingWriteRes);
        putResource(containerReadExistingWriteAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, containerReadExistingWriteRes));

        // Non-existent child with explicit Write ACL
        containerReadNewWriteRes = containerRead + "newWrite";
        putResource(containerReadNewWriteRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, containerReadNewWriteRes));

        // Non-existent child with explicit Append ACL
        containerReadNewAppendRes = containerRead + "newAppend";
        putResource(containerReadNewAppendRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Append .
                        """, containerReadNewAppendRes));

        // Existing child with no own ACL (tests non-inheritance of acl:accessTo)
        containerReadChildNoOwnAclRes = containerRead + "childNoOwnAcl";
        putEmptyResource(containerReadChildNoOwnAclRes);

        /*
         * Matrix 2 & 3: containerAppend/ (acl:Append on container + acl:default)
         */
        containerAppend = address + "containerAppend/";
        containerAppendAcl = containerAppend + ".acl";
        putEmptyResource(containerAppend);
        putResource(containerAppendAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:default <%s> ;
                                acl:mode acl:Append .
                        """, containerAppend, containerAppend));

        // Non-existent child inheriting Append
        containerAppendNewInheritedRes = containerAppend + "newInherited";

        // Non-existent child with explicit Write ACL
        containerAppendNewExplicitWriteRes = containerAppend + "newExplicitWrite";
        putResource(containerAppendNewExplicitWriteRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, containerAppendNewExplicitWriteRes));

        // Existing child with explicit Write ACL (DELETE must still fail: container
        // only has Append)
        containerAppendExistingExplicitWriteRes = containerAppend + "existingExplicitWrite";
        putEmptyResource(containerAppendExistingExplicitWriteRes);
        putResource(containerAppendExistingExplicitWriteRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, containerAppendExistingExplicitWriteRes));

        /*
         * Matrix 2, 3 & 4: containerWrite/ (acl:Write on container + acl:default)
         */
        containerWrite = address + "containerWrite/";
        containerWriteAcl = containerWrite + ".acl";
        putEmptyResource(containerWrite);
        putResource(containerWriteAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:default <%s> ;
                                acl:mode acl:Write .
                        """, containerWrite, containerWrite));

        // Non-existent child inheriting Write
        containerWriteNewInheritedRes = containerWrite + "newInherited";

        // Existing child inheriting Write
        containerWriteExistingInheritedRes = containerWrite + "existingInherited";
        putEmptyResource(containerWriteExistingInheritedRes);

        // Existing child with explicit Write ACL
        containerWriteExistingExplicitWriteRes = containerWrite + "existingExplicitWrite";
        putEmptyResource(containerWriteExistingExplicitWriteRes);
        putResource(containerWriteExistingExplicitWriteRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Write .
                        """, containerWriteExistingExplicitWriteRes));

        // Existing child whose own Read ACL shadows containerWrite's default Write
        containerWriteShadowReadRes = containerWrite + "shadowRead";
        containerWriteShadowReadAcl = containerWriteShadowReadRes + ".acl";
        putEmptyResource(containerWriteShadowReadRes);
        putResource(containerWriteShadowReadAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Read .
                        """, containerWriteShadowReadRes));

        // Existing child whose own Append ACL shadows containerWrite's default Write
        containerWriteShadowAppendRes = containerWrite + "shadowAppend";
        putEmptyResource(containerWriteShadowAppendRes);
        putResource(containerWriteShadowAppendRes + ".acl", String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass acl:AuthenticatedAgent ;
                                acl:accessTo <%s> ;
                                acl:mode acl:Append .
                        """, containerWriteShadowAppendRes));

        /*
         * Matrix 4: inheritance fixtures
         */
        containerInheritedRead = address + "testInheritedRule/";
        containerInheritedReadAcl = containerInheritedRead + ".acl";
        putEmptyResource(containerInheritedRead);
        putEmptyResource(containerInheritedRead + "directFile");
        putEmptyResource(containerInheritedRead + "someContainer/");
        putEmptyResource(containerInheritedRead + "someContainer/someFile");
        putResource(containerInheritedReadAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            @prefix foaf: <http://xmlns.com/foaf/0.1/> .
                            <#auth> a acl:Authorization ;
                                acl:agentClass foaf:Agent ;
                                acl:default <%s> ;
                                acl:mode acl:Read .
                        """, containerInheritedRead));

        containerInheritedControl = address + "containerInheritedControl/";
        containerInheritedControlAcl = containerInheritedControl + ".acl";
        putEmptyResource(containerInheritedControl);
        putEmptyResource(containerInheritedControl + "child");
        putResource(containerInheritedControlAcl, String.format(
                """
                            @prefix acl: <http://www.w3.org/ns/auth/acl#> .
                            <#auth> a acl:Authorization ;
                                acl:agent <%s> ;
                                acl:default <%s> ;
                                acl:mode acl:Control .
                        """, webid, containerInheritedControl));

        /*
         * PATCH bodies
         */
        patchInsertDelete = """
                @prefix solid: <http://www.w3.org/ns/solid/terms#> .
                @prefix ex: <http://www.example.org/terms#> .
                _:rename a solid:InsertDeletePatch ;
                  solid:where   { ?person ex:familyName "Garcia" . } ;
                  solid:inserts { ?person ex:givenName "Alex" . } ;
                  solid:deletes { ?person ex:givenName "Claudia" . } .
                """;

        patchInsert = """
                @prefix solid: <http://www.w3.org/ns/solid/terms#> .
                @prefix ex: <http://www.example.org/terms#> .
                _:rename a solid:InsertDeletePatch ;
                  solid:where   { ?person ex:familyName "Garcia" . } ;
                  solid:inserts { ?person ex:givenName "Alex" . } .
                """;

        patchDelete = """
                @prefix solid: <http://www.w3.org/ns/solid/terms#> .
                @prefix ex: <http://www.example.org/terms#> .
                _:del a solid:InsertDeletePatch ;
                  solid:deletes { ex:alice ex:givenName "Claudia" . } .
                """;

        evaluator = new AuthorizationEvaluator(envResourceMap, envResourceAclMap);
    }

    /*
     * =========================================================================
     * MATRIX 1A: PUBLIC ACCESS READ
     * =========================================================================
     */

    @Test
    public void testPublicAccessReadGET() {
        assertTrue(evaluator.isAuthorized(publicReadRes, GET, "", null));
    }

    @Test
    public void testPublicAccessReadHEAD() {
        assertTrue(evaluator.isAuthorized(publicReadRes, HEAD, "", null));
    }

    @Test
    public void testPublicAccessReadGETAuthenticated() {
        assertTrue(evaluator.isAuthorized(publicReadRes, GET, "", webid));
    }

    @Test
    public void testPublicAccessReadPrivilegesUnauthenticated() {
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(publicReadRes, null);
        assertTrue(privileges.allows(AccessMode.READ));
        assertFalse(privileges.allows(AccessMode.WRITE));
        assertFalse(privileges.allows(AccessMode.APPEND));
        assertFalse(privileges.allows(AccessMode.CONTROL));

        Map<String, Set<String>> wacAllow = parseWacAllow(privileges.toWacAllowHeader());
        assertEquals(modes("read"), wacAllow.get("public"));
        assertEquals(modes("read"), wacAllow.get("user"));
    }

    @Test
    public void testPublicAccessReadPATCHappendOnly() {
        assertFalse(evaluator.isAuthorized(publicReadRes, PATCH, patchInsert, null));
    }

    @Test
    public void testPublicAccessReadPATCHwithDelete() {
        assertFalse(evaluator.isAuthorized(publicReadRes, PATCH, patchInsertDelete, null));
    }

    @Test
    public void testPublicAccessReadPATCHdeleteOnly() {
        assertFalse(evaluator.isAuthorized(publicReadRes, PATCH, patchDelete, null));
    }

    @Test
    public void testPublicAccessReadPOST() {
        assertFalse(evaluator.isAuthorized(publicReadRes, POST, "", null));
    }

    @Test
    public void testPublicAccessReadPUT() {
        assertFalse(evaluator.isAuthorized(publicReadRes, PUT, "", null));
    }

    @Test
    public void testPublicAccessReadDELETE() {
        assertFalse(evaluator.isAuthorized(publicReadRes, DELETE, "", null));
    }

    @Test
    public void testPublicAccessReadAclGETDenied() {
        assertFalse(evaluator.isAuthorized(publicReadAcl, GET, "", null));
        assertFalse(evaluator.evaluateAccessPrivileges(publicReadAcl, null).allows(AccessMode.CONTROL));
    }

    @Test
    public void testPublicAccessReadAclGETAuthenticatedDenied() {
        assertFalse(evaluator.isAuthorized(publicReadAcl, GET, "", webid));
        assertFalse(evaluator.evaluateAccessPrivileges(publicReadAcl, webid).allows(AccessMode.CONTROL));
    }

    /*
     * =========================================================================
     * MATRIX 1B: AUTHENTICATED ACCESS WRITE (existing resource, no parent ACL)
     * =========================================================================
     */

    @Test
    public void testAuthenticatedAccessWriteUNAUTHENTICATEDPut() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteRes, PUT, "", null));
    }

    @Test
    public void testAuthenticatedAccessWriteUNAUTHENTICATEDDelete() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteRes, DELETE, "", null));
    }

    @Test
    public void testAuthenticatedAccessWriteGET() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteRes, GET, "", webid));
    }

    @Test
    public void testAuthenticatedAccessWriteHEAD() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteRes, HEAD, "", webid));
    }

    @Test
    public void testAuthenticatedAccessWritePrivileges() {
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(authenticatedWriteRes, webid);
        assertFalse(privileges.allows(AccessMode.READ));
        assertTrue(privileges.allows(AccessMode.WRITE));
        assertTrue(privileges.allows(AccessMode.APPEND));
        assertFalse(privileges.allows(AccessMode.CONTROL));

        Map<String, Set<String>> wacAllow = parseWacAllow(privileges.toWacAllowHeader());
        assertTrue(wacAllow.getOrDefault("public", Collections.emptySet()).isEmpty());
        assertTrue(wacAllow.getOrDefault("user", Collections.emptySet()).contains("write"));
    }

    @Test
    public void testAuthenticatedAccessWritePATCHwithDelete() {
        assertTrue(evaluator.isAuthorized(authenticatedWriteRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testAuthenticatedAccessWritePATCHappendOnly() {
        assertTrue(evaluator.isAuthorized(authenticatedWriteRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testAuthenticatedAccessWritePATCHdeleteOnly() {
        assertTrue(evaluator.isAuthorized(authenticatedWriteRes, PATCH, patchDelete, webid));
    }

    @Test
    public void testAuthenticatedAccessWritePOST() {
        assertTrue(evaluator.isAuthorized(authenticatedWriteRes, POST, "", webid));
    }

    @Test
    public void testAuthenticatedAccessWritePUTReplaceExisting() {
        assertTrue(evaluator.isAuthorized(authenticatedWriteRes, PUT, "", webid));
    }

    @Test
    public void testAuthenticatedAccessWriteDELETEWithoutContainerWriteDenied() {
        // Parent container `address` has no acl:Write -> MUST deny per
        // #server-delete-operation
        assertFalse(evaluator.isAuthorized(authenticatedWriteRes, DELETE, "", webid));
    }

    @Test
    public void testAuthenticatedAccessWriteAclGETDenied() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteAcl, GET, "", webid));
        assertFalse(evaluator.evaluateAccessPrivileges(authenticatedWriteAcl, webid).allows(AccessMode.CONTROL));
    }

    @Test
    public void testAuthenticatedAccessWriteAclPUTDenied() {
        assertFalse(evaluator.isAuthorized(authenticatedWriteAcl, PUT, "", webid));
    }

    /*
     * =========================================================================
     * MATRIX 1C: AGENT GROUP ACCESS APPEND
     * =========================================================================
     */

    @Test
    public void testGroupAccessAppendUNAUTHENTICATED() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, PATCH, patchInsert, null));
    }

    @Test
    public void testGroupAccessAppendNonMemberPATCH() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, PATCH, patchInsert, otherWebid));
    }

    @Test
    public void testGroupAccessAppendNonMemberPOST() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, POST, "", otherWebid));
    }

    @Test
    public void testGroupAccessAppendGET() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, GET, "", webid));
    }

    @Test
    public void testGroupAccessAppendHEAD() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, HEAD, "", webid));
    }

    @Test
    public void testGroupAccessAppendPrivileges() {
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(groupAppendRes, webid);
        assertFalse(privileges.allows(AccessMode.READ));
        assertFalse(privileges.allows(AccessMode.WRITE));
        assertTrue(privileges.allows(AccessMode.APPEND));
        assertFalse(privileges.allows(AccessMode.CONTROL));

        Map<String, Set<String>> wacAllow = parseWacAllow(privileges.toWacAllowHeader());
        assertTrue(wacAllow.getOrDefault("public", Collections.emptySet()).isEmpty());
        assertEquals(modes("append"), wacAllow.get("user"));
    }

    @Test
    public void testGroupAccessAppendPATCHwithDelete() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testGroupAccessAppendPATCHdeleteOnly() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, PATCH, patchDelete, webid));
    }

    @Test
    public void testGroupAccessAppendPATCHappendOnly() {
        assertTrue(evaluator.isAuthorized(groupAppendRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testGroupAccessAppendPOST() {
        assertTrue(evaluator.isAuthorized(groupAppendRes, POST, "", webid));
    }

    @Test
    public void testGroupAccessAppendPUT() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, PUT, "", webid));
    }

    @Test
    public void testGroupAccessAppendDELETE() {
        assertFalse(evaluator.isAuthorized(groupAppendRes, DELETE, "", webid));
    }

    @Test
    public void testGroupAccessAppendAclGETDenied() {
        assertFalse(evaluator.isAuthorized(groupAppendAcl, GET, "", webid));
        assertFalse(evaluator.evaluateAccessPrivileges(groupAppendAcl, webid).allows(AccessMode.CONTROL));
    }

    /*
     * =========================================================================
     * MATRIX 1D: AGENT ACCESS CONTROL
     * =========================================================================
     */

    @Test
    public void testAgentAccessControlUNAUTHENTICATED() {
        assertFalse(evaluator.isAuthorized(agentControlAcl, PUT, "", null));
        assertFalse(evaluator.evaluateAccessPrivileges(agentControlAcl, null).allows(AccessMode.CONTROL));
    }

    @Test
    public void testAgentAccessControlOtherAgentDenied() {
        assertFalse(evaluator.isAuthorized(agentControlAcl, GET, "", otherWebid));
        assertFalse(evaluator.evaluateAccessPrivileges(agentControlAcl, otherWebid).allows(AccessMode.CONTROL));
    }

    @Test
    public void testAgentAccessControlGET() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, GET, "", webid));
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(agentControlAcl, webid);
        assertTrue(privileges.allows(AccessMode.CONTROL));

        Map<String, Set<String>> wacAllow = parseWacAllow(privileges.toWacAllowHeader());
        assertEquals(modes("control"), wacAllow.get("user"));
        assertTrue(wacAllow.getOrDefault("public", Collections.emptySet()).isEmpty());
    }

    @Test
    public void testAgentAccessControlHEAD() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, HEAD, "", webid));
    }

    @Test
    public void testAgentAccessControlPATCHwithDelete() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testAgentAccessControlPATCHappendOnly() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, PATCH, patchInsert, webid));
    }

    @Test
    public void testAgentAccessControlPOST() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, POST, "", webid));
    }

    @Test
    public void testAgentAccessControlPUT() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, PUT, "", webid));
    }

    @Test
    public void testAgentAccessControlDELETE() {
        assertTrue(evaluator.isAuthorized(agentControlAcl, DELETE, "", webid));
    }

    // Control rights on .acl do NOT grant access to the associated resource
    @Test
    public void testAgentAccessControlUNAUTHENTICATEDResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, GET, "", null));
    }

    @Test
    public void testAgentAccessControlGETResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, GET, "", webid));
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(agentControlRes, webid);
        assertFalse(privileges.allows(AccessMode.READ));
        assertTrue(privileges.allows(AccessMode.CONTROL));
    }

    @Test
    public void testAgentAccessControlHEADResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, HEAD, "", webid));
    }

    @Test
    public void testAgentAccessControlPATCHwithDeleteResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testAgentAccessControlPATCHappendOnlyResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testAgentAccessControlPOSTResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, POST, "", webid));
    }

    @Test
    public void testAgentAccessControlPUTResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, PUT, "", webid));
    }

    @Test
    public void testAgentAccessControlDELETEResource() {
        assertFalse(evaluator.isAuthorized(agentControlRes, DELETE, "", webid));
    }

    /*
     * =========================================================================
     * MATRIX 1E: NO ACL FOUND
     * =========================================================================
     */

    @Test
    public void testNoAclFoundUNAUTHENTICATED() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, PUT, "", null));
    }

    @Test
    public void testNoAclFoundGET() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, GET, "", webid));
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(noAclFoundRes, webid);
        assertFalse(privileges.allows(AccessMode.READ));
        assertFalse(privileges.allows(AccessMode.WRITE));
        assertFalse(privileges.allows(AccessMode.APPEND));
        assertFalse(privileges.allows(AccessMode.CONTROL));
    }

    @Test
    public void testNoAclFoundHEAD() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, HEAD, "", webid));
    }

    @Test
    public void testNoAclFoundPATCHwithDelete() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testNoAclFoundPATCHappendOnly() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testNoAclFoundPOST() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, POST, "", webid));
    }

    @Test
    public void testNoAclFoundPUT() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, PUT, "", webid));
    }

    @Test
    public void testNoAclFoundDELETE() {
        assertFalse(evaluator.isAuthorized(noAclFoundRes, DELETE, "", webid));
    }

    /*
     * =========================================================================
     * MATRIX 2: CONTAINER-DEPENDENT CREATE & REPLACE (POST, PUT, PATCH)
     * =========================================================================
     */

    @Test
    public void testPOSTContainerWithAppendAllowed() {
        assertTrue(evaluator.isAuthorized(containerAppend, POST, "", webid));
    }

    @Test
    public void testPOSTContainerWithWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerWrite, POST, "", webid));
    }

    @Test
    public void testPOSTContainerWithReadOnlyDenied() {
        assertFalse(evaluator.isAuthorized(containerRead, POST, "", webid));
    }

    @Test
    public void testPUTCreateWithContainerWriteAndInheritedWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerWriteNewInheritedRes, PUT, "", webid));
    }

    @Test
    public void testPUTCreateWithContainerAppendAndExplicitResourceWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerAppendNewExplicitWriteRes, PUT, "", webid));
    }

    @Test
    public void testPUTCreateWithContainerAppendAndInheritedAppendOnlyDenied() {
        // Creating via PUT also requires acl:Write on the new resource
        assertFalse(evaluator.isAuthorized(containerAppendNewInheritedRes, PUT, "", webid));
    }

    @Test
    public void testPUTCreateWithContainerReadOnlyAndExplicitResourceWriteDenied() {
        assertFalse(evaluator.isAuthorized(containerReadNewWriteRes, PUT, "", webid));
    }

    @Test
    public void testPUTCreateWithNoContainerAclAndExplicitResourceWriteDenied() {
        assertFalse(evaluator.isAuthorized(nonExistentWriteNoParentAclRes, PUT, "", webid));
    }

    @Test
    public void testPUTReplaceExistingWithContainerReadOnlyAndResourceWriteAllowed() {
        // Replacing an existing resource requires only acl:Write on the resource itself
        assertTrue(evaluator.isAuthorized(containerReadExistingWriteRes, PUT, "", webid));
    }

    @Test
    public void testPATCHCreateInsertOnlyWithContainerAppendAllowed() {
        assertTrue(evaluator.isAuthorized(containerAppendNewInheritedRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testPATCHCreateInsertDeleteWithContainerAppendDenied() {
        assertFalse(evaluator.isAuthorized(containerAppendNewInheritedRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testPATCHCreateInsertDeleteWithContainerWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerWriteNewInheritedRes, PATCH, patchInsertDelete, webid));
    }

    @Test
    public void testPATCHCreateInsertOnlyWithContainerReadOnlyDenied() {
        assertFalse(evaluator.isAuthorized(containerReadNewAppendRes, PATCH, patchInsert, webid));
    }

    /*
     * =========================================================================
     * MATRIX 3: CONTAINER-DEPENDENT DELETE
     * =========================================================================
     */

    @Test
    public void testDELETEWithContainerWriteAndInheritedWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerWriteExistingInheritedRes, DELETE, "", webid));
    }

    @Test
    public void testDELETEWithContainerWriteAndExplicitResourceWriteAllowed() {
        assertTrue(evaluator.isAuthorized(containerWriteExistingExplicitWriteRes, DELETE, "", webid));
    }

    @Test
    public void testDELETEWithContainerAppendAndExplicitResourceWriteDenied() {
        assertFalse(evaluator.isAuthorized(containerAppendExistingExplicitWriteRes, DELETE, "", webid));
    }

    @Test
    public void testDELETEWithContainerReadAndExplicitResourceWriteDenied() {
        assertFalse(evaluator.isAuthorized(containerReadExistingWriteRes, DELETE, "", webid));
    }

    @Test
    public void testDELETEWithContainerWriteAndResourceShadowReadDenied() {
        assertFalse(evaluator.isAuthorized(containerWriteShadowReadRes, DELETE, "", webid));
    }

    @Test
    public void testDELETEWithContainerWriteAndResourceShadowAppendDenied() {
        assertFalse(evaluator.isAuthorized(containerWriteShadowAppendRes, DELETE, "", webid));
    }

    /*
     * =========================================================================
     * MATRIX 4: EFFECTIVE ACL & INHERITANCE BOUNDARIES FOR CRUD
     * =========================================================================
     */

    @Test
    public void testInheritedPublicReadDirectChild() {
        String resource = containerInheritedRead + "directFile";
        assertTrue(evaluator.isAuthorized(resource, GET, "", null));
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(resource, null);
        assertTrue(privileges.allows(AccessMode.READ));
        Map<String, Set<String>> wacAllow = parseWacAllow(privileges.toWacAllowHeader());
        assertEquals(modes("read"), wacAllow.get("public"));
    }

    @Test
    public void testInheritedPublicReadNestedDescendant() {
        String resource = containerInheritedRead + "someContainer/someFile";
        assertTrue(evaluator.isAuthorized(resource, GET, "", null));
        assertTrue(evaluator.evaluateAccessPrivileges(resource, null).allows(AccessMode.READ));
    }

    @Test
    public void testContainerAccessToDoesNotInheritToChild() {
        assertFalse(evaluator.isAuthorized(containerReadChildNoOwnAclRes, GET, "", null));
        assertFalse(evaluator.evaluateAccessPrivileges(containerReadChildNoOwnAclRes, null).allows(AccessMode.READ));
    }

    @Test
    public void testShadowingChildOwnAclAllowsOwnRead() {
        assertTrue(evaluator.isAuthorized(containerWriteShadowReadRes, GET, "", webid));
        AccessPrivileges privileges = evaluator.evaluateAccessPrivileges(containerWriteShadowReadRes, webid);
        assertTrue(privileges.allows(AccessMode.READ));
        assertFalse(privileges.allows(AccessMode.WRITE));
        assertFalse(privileges.allows(AccessMode.APPEND));
    }

    @Test
    public void testShadowingChildOwnAclBlocksParentDefaultWritePUT() {
        assertFalse(evaluator.isAuthorized(containerWriteShadowReadRes, PUT, "", webid));
    }

    @Test
    public void testShadowingChildOwnAclBlocksParentDefaultWritePATCH() {
        assertFalse(evaluator.isAuthorized(containerWriteShadowReadRes, PATCH, patchInsert, webid));
    }

    @Test
    public void testInheritedControlAllowsGETOnChildAcl() {
        String childAcl = containerInheritedControl + "child.acl";
        assertTrue(evaluator.isAuthorized(childAcl, GET, "", webid));
        assertTrue(evaluator.evaluateAccessPrivileges(childAcl, webid).allows(AccessMode.CONTROL));
    }

    @Test
    public void testInheritedControlAllowsPUTOnChildAcl() {
        String childAcl = containerInheritedControl + "child.acl";
        assertTrue(evaluator.isAuthorized(childAcl, PUT, "", webid));
    }
}