package edu.kit.aifb.solid.wac.query;

import java.util.List;
import java.util.Map;
import org.apache.jena.query.Dataset;
import edu.kit.aifb.solid.wac.WacMapping;
import edu.kit.aifb.solid.wac.query.conditions.ConditionQuery;
import edu.kit.aifb.solid.wac.query.conditions.ConditionQueryBuilder;
import edu.kit.aifb.solid.wac.query.conditions.client.ClientConditionEngine;
import edu.kit.aifb.solid.wac.query.core.AgentQuery;
import edu.kit.aifb.solid.wac.query.core.AgentQueryBuilder;
import edu.kit.aifb.solid.wac.query.core.AgentQueryEngine;

/**
 * A builder-pattern for ACL Queries.
 */
public class WacEngine implements AgentQueryEngine, ClientConditionEngine {

    /**
     *
     * Get a query builder in the current application environment:
     *
     * @param envResourceMap    a mapping of URI string to RDF datasets, s.t. the
     *                          query may look up data, .acl or specific
     *                          agentGroups.
     * @param envResourceAclMap a mapping of URI string of a resource to its
     *                          corresponding .acl
     * @return a new builder (for the provided environment)
     */
    public static WacEngine newEngine(Map<String, Dataset> envResourceMap, WacMapping envResourceAclMap) {
        return new WacEngine(envResourceMap, envResourceAclMap);
    }

    private WacEngine(Map<String, Dataset> resourceMap, WacMapping resourceAclMap) {
        this.resourceMap = resourceMap;
        this.resourceAclMap = resourceAclMap;
    }

    // RESOURCE DATA (-> for lookup of resources, e.g. .acl and resources of
    // agentGroup)
    private final Map<String, Dataset> resourceMap;

    // RESOURCE-ACL MAP (-> isForControlRequest)
    private final WacMapping resourceAclMap;

    // REQUEST DATA
    private String resource;
    private String method;
    private String body;
    private String webId;
    private String clientId;

    /**
     * Set the action used to access the resource.
     *
     * @param resource
     * @param method
     * @param body
     * @return the builder
     */
    public WacEngine forRequest(String resource, String method, String body) {
        this.resource = resource;
        this.method = method;
        this.body = body;
        return this;
    }

    /**
     * Set the webid of the accessing agent. Remains {@code null} if unknown.
     *
     * @param webId
     * @return the builder
     */
    public WacEngine byAgent(String webId) {
        this.webId = webId;
        return this;
    }

    /**
     * Set the clientId of the accessing client. Remains {@code null} if unknown.
     *
     * @param clientId
     * @return the builder
     */
    public WacEngine withClient(String clientId) {
        this.clientId = clientId;
        return this;
    }

    public WacEngine clear() {
        this.resource = null;
        this.method = null;
        this.body = null;
        this.webId = null;
        this.clientId = null;
        return this;
    }

    public String check() {
        // agent
        AgentQueryBuilder queryBuilder = AgentQueryBuilder
                .newBuilder(this.resourceMap, this.resourceAclMap)
                .forRequest(this.resource, this.method, this.body)
                .byAgent(this.webId);
        AgentQuery[] queries = queryBuilder.build();
        // conditions
        ConditionQueryBuilder conditionBuilder = ConditionQueryBuilder
                .newBuilder(this.resourceMap)
                .withClient(this.clientId);
        // exec
        for (AgentQuery query : queries) {
            List<String> ruleMatches = query.exec();
            if (ruleMatches.size() == 0) {
                continue;
            }
            
            for (String authorization : ruleMatches) {
                ConditionQuery[] conditions = conditionBuilder
                        .onAuthorization(authorization)
                        .build();
                for (ConditionQuery condition : conditions) {
                    if (!condition.isTrue()) {
                        continue;
                    }
                    return authorization;
                }
            }
        }
        return null;
    }

}
