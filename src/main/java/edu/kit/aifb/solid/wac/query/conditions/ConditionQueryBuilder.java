package edu.kit.aifb.solid.wac.query.conditions;

import java.util.Map;
import org.apache.jena.query.Dataset;

import edu.kit.aifb.solid.wac.query.conditions.client.QueryForClient;
import edu.kit.aifb.solid.wac.query.conditions.client.QueryForClientGroup;
import edu.kit.aifb.solid.wac.query.conditions.client.QueryForPublicClient;

/**
 * A builder-pattern for ACL Condition Queries ({@link Conditions}).
 */
public class ConditionQueryBuilder {

    /**
     *
     * Get a query builder in the current application environment:
     *
     * @param authoritativeACL the dataset containing the authoritative ACL statements to check conditions with
     * @param envResourceMap a mapping of URI string to RDF datasets, s.t. the
     * query may look up data, .acl or specific agentGroups
     * @return a new builder (for the provided environment)
     */
    public static ConditionQueryBuilder newBuilder(Map<String, Dataset> envResourceMap) {
        return new ConditionQueryBuilder(envResourceMap);
    }

    private ConditionQueryBuilder(Map<String, Dataset> resourceMap) {
        this.resourceMap = resourceMap;
    }

    // RESOURCE DATA (-> for lookup of resources, e.g. .acl and resources of agentGroup)
    private final Map<String, Dataset> resourceMap;

    private String authorizationURI;
    private String clientId;


    /**
     * Set the authorization used to access the resource.
     *
     * @param resource
     * @param method
     * @param body
     * @return the builder
     */
    public ConditionQueryBuilder onAuthorization(String authorizationURI) {
        this.authorizationURI = authorizationURI;
        return this;
    }

    /**
     * Set the clientId of the accessing client. Remains {@code null} if unknown.
     *
     * @param clientId
     * @return the builder
     */
    public ConditionQueryBuilder withClient(String clientId) {
        this.clientId = clientId;
        return this;
    }

    /**
     * Build all {@link ConditionQuery} from the information currently in the builder.
     *
     * @return the {@link ConditionQuery} array of length 1 (if webid is {@code null},
     * no valid authentication assumed) or length 4 (if webid provided, valid
     * authentication assumed)
     */
    public ConditionQuery[] build() {
        Dataset authoritativeACL = this.resourceMap.get(this.authorizationURI.split("#")[0]); // get authoritative Dataset for Rule
        ConditionQuery pub = new QueryForPublicClient(authoritativeACL, this.authorizationURI);
        if (this.clientId == null) {
            ConditionQuery[] result = {pub};
            return result;
        }
        ConditionQuery client = new QueryForClient(authoritativeACL, this.authorizationURI, this.clientId);
        ConditionQuery group = new QueryForClientGroup(authoritativeACL, this.authorizationURI, this.clientId, this.resourceMap);
        ConditionQuery[] result = {pub, client, group};
        return result;
    }

}
