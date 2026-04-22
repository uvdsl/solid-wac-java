package edu.kit.aifb.solid.wac.query.conditions.client;

import org.apache.jena.query.Dataset;
import org.apache.jena.query.QueryExecution;
import org.apache.jena.query.QueryExecutionFactory;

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
 *         ?condition a acl:ClientCondition .
 *       }
 *     }
 *     UNION 
 *     {
 *       # (b) A condition is present and it matches the specified client.
 *       $authorization acl:condition [ a acl:ClientCondition; acl:client $client ] .
 *     }
 *   }
 * }
 * </pre>
 */
public class QueryForClient extends ConditionQuery {

    private String authorizationURI;
    private String withClient;

    public QueryForClient(Dataset inAuthoritativeACL, String onAuthorization, String withClient) {
        super(inAuthoritativeACL, onAuthorization, Conditions.ClientCondition);
        this.authorizationURI = onAuthorization;
        if (withClient == null) {
            throw new IllegalArgumentException("Cannot build client query for client `null`");
        }
        this.withClient = withClient;
        String clientTriple = "<" + this.authorizationURI + "> acl:condition [ a <"+ Conditions.ClientCondition +">; acl:client <" + withClient + "> ] .";
        this.unionToQueryBGPs(clientTriple);
    }

    @Override
    public boolean isTrue() {
        if (this.withClient == null) {
            throw new IllegalArgumentException("Cannot execute agent query for webid `null`");
        }
        String queryString = this.getQueryWithCurrentBGPs();
        QueryExecution qexec = QueryExecutionFactory.create(queryString, this.authoritativeACL);
        return qexec.execAsk();
    }

}
