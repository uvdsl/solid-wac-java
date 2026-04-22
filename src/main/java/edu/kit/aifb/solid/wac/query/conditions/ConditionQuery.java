package edu.kit.aifb.solid.wac.query.conditions;

import org.apache.jena.query.Dataset;

import edu.kit.aifb.solid.wac.Namespaces;

/**
 * Just a little abstract class to provide the base functionality for
 * ConditionQueries. Concrete implementations of this class specify how it is
 * expressed which conditions must hold on an authorization, e.g. using
 * {@code appendToQueryBGPs(String bgps)}.
 *
 * See also {@link AuthenticationContextVariable}
 *
 */
public abstract class ConditionQuery {

    private String authorizationURI;
    protected final Dataset authoritativeACL;
    private String queryBGPs;
    private String conditionType;

    public ConditionQuery(Dataset inAuthoritativeACL, String onAuthorization, String forConditionType) {
        this.authoritativeACL = inAuthoritativeACL;
        this.authorizationURI = onAuthorization;
        this.conditionType = forConditionType;

        StringBuilder queryBGPsb = new StringBuilder();

        // basic
        String typeTriple = " <" + this.authorizationURI + "> a acl:Authorization .";
        queryBGPsb.append(typeTriple);
        queryBGPsb.append("\n");

        // condition not exists
        String notExistsPattern = "{ FILTER NOT EXISTS { <" + this.authorizationURI + "> acl:condition [ a <" + this.conditionType + "> ] . }}";
        queryBGPsb.append(notExistsPattern);
        queryBGPsb.append("\n");

        // save to String
        queryBGPs = queryBGPsb.toString();

        // ! what particular condition? 
        // implementations of this class should 
        // (1) UNION the triples for the condition type (e.g., public client / client webid / client group), e.g. using appendToQueryBGPs(...)
        // (2) specify how these BGPs are used in a query or multiple queries in exec().
    }

    protected void unionToQueryBGPs(String bgps) {
        this.queryBGPs += "UNION { " + bgps + " }\n";
    }

    @Deprecated
    protected void appendToQueryBGPs(String bgps) {
        this.queryBGPs += bgps;
    }

    protected String getQueryBGPs() {
        return this.queryBGPs;
    }

    /**
     * You may want to override this method, e.g. if you want to do link
     * traversal e.g. for clientGroup.
     *
     * @return a basic query string
     */
    protected String getQueryWithCurrentBGPs() {
        return String.format("""
                                PREFIX acl: <%s>
                                ASK WHERE {
                                    %s
                                }
                            """, Namespaces.ACL, this.queryBGPs);
    }

    /**
     * execute the query
     *
     * @return whether or not the conditions (if any) listed on the authorization are satisfied
     */
    public abstract boolean isTrue();
}