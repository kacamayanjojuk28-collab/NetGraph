import groovy.json.JsonOutput
import java.security.SecureRandom
import jenkins.model.Jenkins
import hudson.model.ChoiceParameterDefinition
import hudson.model.ParametersAction
import hudson.model.ParametersDefinitionProperty
import hudson.model.StringParameterValue
import hudson.model.User
import hudson.security.HudsonPrivateSecurityRealm
import jenkins.security.ApiTokenProperty
import org.jenkinsci.plugins.workflow.job.WorkflowJob
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition

def server = Jenkins.get()
def configs = ['R2911.txt', 'demo-erp.txt', 'demo-veritabani.txt']
def job = server.getItem('NetGraph-Policy')
if (job == null) {
    job = server.createProject(WorkflowJob, 'NetGraph-Policy')
}
def revised = new File('/opt/netgraph/Jenkinsfile').getText('UTF-8')
if (job instanceof WorkflowJob && (job.definition?.script != revised || !job.getProperty(ParametersDefinitionProperty)?.getParameterDefinition('DRIVER'))) {
    if (job.configFile.file.exists()) {
        def copy = new File(job.rootDir, 'config.pre-bandwidth.xml')
        if (!copy.exists()) copy.bytes = job.configFile.file.bytes
    }
    job.removeProperty(ParametersDefinitionProperty)
    job.addProperty(new ParametersDefinitionProperty([
        new ChoiceParameterDefinition('CONFIG', configs as String[], 'Router configuration'),
        new ChoiceParameterDefinition('LAB', ['normal','low','fault','capacity','security'] as String[], 'Scenario'),
        new ChoiceParameterDefinition('DRIVER', ['live','loopback','cisco-dryrun'] as String[], 'Docker iperf3+tc or loopback')
    ]))
    job.definition = new CpsFlowDefinition(revised, true)
    job.save()
    if (!job.inQueue && !job.isBuilding()) job.scheduleBuild2(5, new ParametersAction([new StringParameterValue('CONFIG','R2911.txt'),new StringParameterValue('LAB','normal'),new StringParameterValue('DRIVER','live')]))
}

// K05: Dedicated service account ('netgraph-bot') instead of admin or arbitrary allUsers[0].
def secretDir = new File('/run/netgraph-secrets')
def secretFile = new File(secretDir, 'jenkins.json')
if (secretDir.exists() && !secretFile.exists()) {
    def realm = server.getSecurityRealm()
    def botId = 'netgraph-bot'
    def bot = User.getById(botId, false)
    if (bot == null && realm instanceof HudsonPrivateSecurityRealm) {
        def rnd = new byte[24]
        new SecureRandom().nextBytes(rnd)
        def pass = rnd.encodeBase64().toString()
        bot = realm.createAccount(botId, pass)
        bot.setFullName('NetGraph Automation Service Account')
        bot.save()
    }
    if (bot != null) {
        def prop = bot.getProperty(ApiTokenProperty)
        if (prop == null) {
            prop = new ApiTokenProperty()
            bot.addProperty(prop)
        }
        // Revoke any previous auto-provisioned tokens before minting a fresh one.
        prop.tokenStore.getTokenListSortedByName().findAll { it.name == 'netgraph-panel-auto' }.each {
            prop.tokenStore.revokeToken(it.uuid)
        }
        def generated = prop.tokenStore.generateNewToken('netgraph-panel-auto')
        bot.save()
        secretFile.setText(JsonOutput.toJson([user: bot.id, token: generated.plainValue]), 'UTF-8')
        println("NetGraph: provisioned dedicated service token for '${bot.id}'")
    }
}
