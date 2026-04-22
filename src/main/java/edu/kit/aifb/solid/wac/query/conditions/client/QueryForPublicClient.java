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
 *         ?condition a ?conditionType .
 *         FILTER ( ?condType IN ( acl:ClientCondition ) ) 
 *       }
 *     }
 *     UNION 
 *     {
 *       # (b) A condition is present and it matches the specified clientClass to be public.
 *       $authorization acl:condition [ a acl:ClientCondition; acl:clientClass foaf:Agent ] .
 *     }
 *   }
 * }
 * </pre>
 */
public class QueryForPublicClient extends ConditionQuery {

    private String authorizationURI;

    public QueryForPublicClient(Dataset inAuthoritativeACL, String onAuthorization) {
        super(inAuthoritativeACL, onAuthorization, Conditions.ClientCondition);
        this.authorizationURI = onAuthorization;
        String clientTriple = "<" + this.authorizationURI + "> acl:condition [ a <"+ Conditions.ClientCondition +">; acl:clientClass <http://xmlns.com/foaf/0.1/Agent> ] .";
        this.unionToQueryBGPs(clientTriple);
    }

    @Override
    public boolean isTrue() {
        String queryString = this.getQueryWithCurrentBGPs();
        QueryExecution qexec = QueryExecutionFactory.create(queryString, this.authoritativeACL);
        return qexec.execAsk();
    }

}
