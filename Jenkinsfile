def runLab(String args) {
    if (isUnix()) {
        sh "NETGRAPH_DRIVER=\"\${DRIVER:-live}\" python3 bant.py ${args}"
    } else {
        bat "set NETGRAPH_DRIVER=%DRIVER%&& python bant.py ${args}"
    }
}
pipeline {
    agent any
    options { disableConcurrentBuilds() }
    triggers { cron('H/30 * * * *') }
    parameters {
        choice(name: 'CONFIG', choices: ['R2911.txt','demo-erp.txt','demo-veritabani.txt'], description: 'ACL model')
        choice(name: 'LAB', choices: ['normal','low','fault','capacity','security'], description: 'Scenario')
        choice(name: 'DRIVER', choices: ['live','loopback','cisco-dryrun'], description: 'Docker iperf3+tc (live) or local loopback')
    }
    stages {
        stage('MEASURE') {
            steps {
                script {
                    if (isUnix() && fileExists('/opt/netgraph/bant.py')) {
                        sh 'for f in lab-profile.json bant.py bant.json inventory.py baseline.json NetGraph.html R2911.txt demo-erp.txt demo-veritabani.txt acl_model.py degisiklik_kontrol.py politika.csv topoloji.json; do cp "/opt/netgraph/$f" . || exit 1; done'
                    }
                    env.LAB_STARTED = 'yes'
                    runLab(isUnix() ? 'MEASURE "$LAB" "$CONFIG"' : 'MEASURE "%LAB%" "%CONFIG%"')
                }
            }
        }
        stage('ANALYZE') {
            steps {
                script {
                    runLab('ANALYZE')
                    env.CHANGE = readFile('run.json').contains('"decision": "OPTIMIZE"') ? 'yes' : 'no'
                }
            }
        }
        stage('BACKUP') {
            when { expression { env.CHANGE == 'yes' } }
            steps { script { runLab('BACKUP') } }
        }
        stage('OPTIMIZE') {
            when { expression { env.CHANGE == 'yes' } }
            steps { script { runLab('OPTIMIZE') } }
        }
        stage('VALIDATE') {
            options { timeout(time: 3, unit: 'MINUTES') }
            steps { script { runLab('VALIDATE') } }
        }
        stage('COMMIT / ROLLBACK') {
            steps {
                script {
                    runLab('FINISH')
                    if (!readFile('run.json').contains('"result": "NORMAL"') && !readFile('run.json').contains('"result": "COMMIT"')) {
                        currentBuild.result = 'UNSTABLE'
                    }
                }
            }
        }
        stage('REPORT') {
            steps { script { runLab('REPORT'); env.REPORTED = 'yes' } }
        }
    }
    post {
        always {
            script {
                if (env.LAB_STARTED == 'yes' && fileExists('run.json')) {
                    try {
                        if (env.REPORTED != 'yes') {
                            try { runLab('RECOVER') } finally { runLab('REPORT') }
                        }
                    } finally {
                        archiveArtifacts artifacts: 'result.json,NetGraph-run.html,backup.json,incident.xml,policy-results.xml,run.json,qos-cisco.txt'
                        if (fileExists('policy-results.xml')) { junit 'policy-results.xml' }
                    }
                }
            }
        }
    }
}