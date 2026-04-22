package edu.kit.aifb.solid.wac.query.conditions.client;

import java.util.Map;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;
import org.apache.jena.query.QuerySolution;
import org.apache.jena.query.ResultSet;

import edu.kit.aifb.solid.wac.Namespaces;
import edu.kit.aifb.solid.wac.query.conditions.ConditionQuery;
import edu.kit.aifb.solid.wac.query.conditions.Conditions;
/**
 * <pre>
 * ASK 
 * WHERE {  
 *     $authorization 
 *     {
 *       # (a) No known condition is present. 
 *       FILTER NOT EXISTS { 
 *         $authorization acl:condition ?condition .
 *         ?condition a ?conditionType .
 *         FILTER ( ?condType IN ( acl:ClientCondition ) ) 
 *       }
 *     }
 *     UNION 
 *     {
 *       # (b) A condition is present and it matches the specified client in a group.
 *       $authorization acl:condition [ a acl:ClientCondition; acl:clientGroup ?group .
 *       BIND( REPLACE(?group, "(#|#.*)", "" ) AS ?grp )
 *     }
 *     GRAPH ?grp {
 *       ?group vcard:hasMember $client.
 *     }
 * }
 * </pre>
 */
public class QueryForClientGroup extends ConditionQuery {

    private final String VARIABLE_FOR_GROUP = "?group";

    private String authorizationURI;
    private String withClient;
    private Map<String, Dataset> clientGroupsMap;

    public QueryForClientGroup(Dataset inAuthoritativeACL, String onAuthorization, String withClient, Map<String, Dataset> clientGroupsMap) {
        super(inAuthoritativeACL, onAuthorization, Conditions.ClientCondition);
        this.authorizationURI = onAuthorization;
        if (withClient == null) {
            throw new IllegalArgumentException("Cannot build client query for client `null`");
        }
        this.withClient = withClient;
        this.clientGroupsMap = clientGroupsMap;
        String clientTriple = "<" + this.authorizationURI + "> acl:condition [ a <"+ Conditions.ClientCondition +">; acl:clientGroup" + this.VARIABLE_FOR_GROUP + " ] .";
        this.unionToQueryBGPs(clientTriple);
    }

    /**
     * override to also return group
     */
    @Override
    protected String getQueryWithCurrentBGPs() {
        return String.format("""
                    PREFIX acl: <%s>
                    SELECT %s WHERE {
                        %s
                    }
                """, Namespaces.ACL, this.VARIABLE_FOR_GROUP, this.getQueryBGPs());
    }

    /**
     * Dynamically generate a new query to look up the client group.
     *
     * @return true or false
     */
    private String generateClientQueryString(String groupName) {
        return String.format("""
                PREFIX vcard: <http://www.w3.org/2006/vcard/ns#>
                ASK WHERE {
                <%s> vcard:hasMember <%s>
                }
                """, groupName, this.withClient);
    }

    /**
     * Find any applicable client group and derefence their URIs to check if the
     * client is a member of any.
     *
     * @return whether or not the client group condition (if any) is satisfied
     */
    @Override
    public boolean isTrue() {
        if (this.withClient == null) {
            throw new IllegalArgumentException("Cannot execute agent query for webid `null`");
        }
        String queryForGroupString = this.getQueryWithCurrentBGPs();
        QueryExecution qexec = QueryExecutionFactory.create(queryForGroupString, this.authoritativeACL);
        ResultSet results = qexec.execSelect();
        while (results.hasNext()) {
            QuerySolution soln = results.next();
            String groupName = soln.getResource(this.VARIABLE_FOR_GROUP).getURI();
            if (!this.clientGroupsMap.containsKey(groupName.split("#")[0])) {
                continue;
            }
            Dataset datasetGroup = this.clientGroupsMap.get(groupName.split("#")[0]);
            String queryStringForAgent = generateClientQueryString(groupName);
            QueryExecution qexecAgent = QueryExecutionFactory.create(queryStringForAgent, datasetGroup);
            boolean resultAgent = qexecAgent.execAsk();
            if (resultAgent) {
                return true;
            }
        }
        return false;
    }
    
}
